pub mod job;

use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Local, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::{broadcast, watch, Mutex as TokioMutex, Notify, RwLock};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::db::{
    Database, NewProcessConfig, ProcessConfig, DEFAULT_AUDIT_RETENTION_DAYS,
    DEFAULT_LOG_RETENTION_DAYS, DESIRED_STATE_RUNNING, DESIRED_STATE_STOPPED,
};
use crate::process::job::JobObject;

pub const DEFAULT_LOG_DIR: &str = r"C:\ProgramData\WinPM\logs";
const BROADCAST_BUFFER_CAPACITY: usize = 1024;
const MAX_BACKOFF_MS: u64 = 300_000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const DEFAULT_MAX_DAILY_LOG_BYTES: u64 = 100 * 1024 * 1024;
const GRACEFUL_STOP_TIMEOUT_MS: u64 = 3_000;

static CONSOLE_OP_LOCK: StdMutex<()> = StdMutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProcessStatus {
    Online,
    Stopped,
    Errored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEvent {
    pub process_id: i64,
    pub process_name: String,
    pub active_filename: String,
    pub stream: LogStream,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub id: i64,
    pub name: String,
    pub interpreter: Option<String>,
    pub script: String,
    pub args: Vec<String>,
    pub working_dir: String,
    pub env_vars: HashMap<String, String>,
    pub auto_start: bool,
    pub desired_state: String,
    pub auto_restart: bool,
    pub restart_delay_ms: i64,
    pub max_restarts: i64,
    pub log_timestamps: bool,
    pub log_retention_days: Option<i64>,
    pub active_log_file: String,
    pub status: ProcessStatus,
    pub pid: Option<u32>,
    pub started_at: Option<DateTime<Utc>>,
    pub uptime_secs: u64,
    pub restart_count: u64,
    pub cpu_usage: f32,
    pub memory_bytes: u64,
    pub last_exit_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessLogDates {
    pub process_id: i64,
    pub process_name: String,
    pub today: String,
    pub active_filename: String,
    pub dates: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogHistoryResult {
    pub process_id: i64,
    pub process_name: String,
    pub today: String,
    pub selected_date: Option<String>,
    pub active_filename: String,
    pub dates: Vec<String>,
    pub count: usize,
    pub lines: Vec<String>,
}

fn max_daily_log_bytes() -> u64 {
    std::env::var("WINPM_MAX_DAILY_LOG_MB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|mb| (1..=10_240).contains(mb))
        .map(|mb| mb * 1024 * 1024)
        .unwrap_or(DEFAULT_MAX_DAILY_LOG_BYTES)
}

struct DailyRotatingFileLogger {
    log_dir: PathBuf,
    safe_name: String,
    current_date: String,
    current_bytes: u64,
    max_bytes: u64,
    cap_notice_written: bool,
    writer: Option<BufWriter<File>>,
}

impl DailyRotatingFileLogger {
    fn new(log_dir: &Path, process_name: &str) -> Result<Self> {
        if !log_dir.exists() {
            fs::create_dir_all(log_dir)
                .with_context(|| format!("Failed to create log dir {}", log_dir.display()))?;
        }

        let safe_name = sanitize_filename(process_name);
        let current_date = current_local_date_str();
        let file_path = daily_log_path(log_dir, &safe_name, &current_date);

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file_path)
            .with_context(|| format!("Failed to open daily log file {}", file_path.display()))?;

        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        let max_bytes = max_daily_log_bytes();

        Ok(Self {
            log_dir: log_dir.to_path_buf(),
            safe_name,
            current_date,
            current_bytes,
            max_bytes,
            cap_notice_written: current_bytes >= max_bytes,
            writer: Some(BufWriter::new(file)),
        })
    }

    fn write_line(&mut self, formatted_line: &str) -> Result<(String, bool)> {
        let today = current_local_date_str();
        let mut rolled_over = false;

        if today != self.current_date || self.writer.is_none() {
            if let Some(mut prev_writer) = self.writer.take() {
                let _ = prev_writer.flush();
            }

            let new_path = daily_log_path(&self.log_dir, &self.safe_name, &today);
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&new_path)
                .with_context(|| {
                    format!("Failed opening rolled-over daily log {}", new_path.display())
                })?;

            let existing_len = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.writer = Some(BufWriter::new(file));
            rolled_over = today != self.current_date;
            self.current_date = today;
            self.current_bytes = existing_len;
            self.cap_notice_written = existing_len >= self.max_bytes;
        }

        let active_filename = format!("{}-{}.log", self.safe_name, self.current_date);
        let line_bytes = (formatted_line.len() + 1) as u64;

        if self.current_bytes.saturating_add(line_bytes) > self.max_bytes {
            if !self.cap_notice_written {
                if let Some(writer) = self.writer.as_mut() {
                    let notice = format!(
                        "[WinPM] Daily log size cap ({} MB) reached for {}; suppressing further disk writes until midnight rollover.\n",
                        self.max_bytes / (1024 * 1024),
                        active_filename
                    );
                    let _ = writer.write_all(notice.as_bytes());
                    let _ = writer.flush();
                    self.current_bytes = self.current_bytes.saturating_add(notice.len() as u64);
                }
                self.cap_notice_written = true;
            }
            return Ok((active_filename, rolled_over));
        }

        if let Some(writer) = self.writer.as_mut() {
            writer.write_all(formatted_line.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
            self.current_bytes = self.current_bytes.saturating_add(line_bytes);
        }

        Ok((active_filename, rolled_over))
    }
}

pub fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            other => other,
        })
        .collect()
}

fn current_local_date_str() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

fn daily_log_filename(safe_name: &str, date_str: &str) -> String {
    format!("{safe_name}-{date_str}.log")
}

fn daily_log_path(log_dir: &Path, safe_name: &str, date_str: &str) -> PathBuf {
    log_dir.join(daily_log_filename(safe_name, date_str))
}

fn parse_daily_log_filename(file_name: &str) -> Option<(&str, NaiveDate)> {
    let stem = file_name.strip_suffix(".log")?;

    if stem.len() <= 11 {
        return None;
    }
    let split_idx = stem.len() - 11;
    if !stem.is_char_boundary(split_idx) {
        return None;
    }

    let (prefix, date_with_dash) = stem.split_at(split_idx);
    let date_str = date_with_dash.strip_prefix('-')?;
    let parsed_date = NaiveDate::parse_from_str(date_str, "%Y-%m-%d").ok()?;
    Some((prefix, parsed_date))
}

fn list_process_daily_files(log_dir: &Path, safe_name: &str) -> Vec<(NaiveDate, String, PathBuf)> {
    let mut matches = Vec::new();
    if let Ok(entries) = fs::read_dir(log_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Some((prefix, date)) = parse_daily_log_filename(fname) {
                if prefix.eq_ignore_ascii_case(safe_name) {
                    matches.push((date, date.format("%Y-%m-%d").to_string(), path));
                }
            }
        }
    }

    matches.sort_by(|a, b| b.0.cmp(&a.0));
    matches
}

struct RuntimeMetrics {
    status: ProcessStatus,
    pid: Option<u32>,
    started_at: Option<DateTime<Utc>>,
    restart_count: u64,
    cpu_usage: f32,
    memory_bytes: u64,
    last_exit_code: Option<i32>,
}

impl Default for RuntimeMetrics {
    fn default() -> Self {
        Self {
            status: ProcessStatus::Stopped,
            pid: None,
            started_at: None,
            restart_count: 0,
            cpu_usage: 0.0,
            memory_bytes: 0,
            last_exit_code: None,
        }
    }
}

struct ManagedEntry {
    config: RwLock<ProcessConfig>,
    metrics: RwLock<RuntimeMetrics>,
    lifecycle_lock: TokioMutex<()>,
    log_tx: broadcast::Sender<LogEvent>,
    logger: Arc<StdMutex<DailyRotatingFileLogger>>,
    cleanup_notify: Arc<Notify>,
    supervisor_stop_tx: RwLock<Option<watch::Sender<bool>>>,
    supervisor_handle: RwLock<Option<JoinHandle<()>>>,
}

impl ManagedEntry {
    fn new(config: ProcessConfig, log_dir: &Path, cleanup_notify: Arc<Notify>) -> Result<Self> {
        let logger = DailyRotatingFileLogger::new(log_dir, &config.name)?;
        let (log_tx, _) = broadcast::channel(BROADCAST_BUFFER_CAPACITY);

        Ok(Self {
            config: RwLock::new(config),
            metrics: RwLock::new(RuntimeMetrics::default()),
            lifecycle_lock: TokioMutex::new(()),
            log_tx,
            logger: Arc::new(StdMutex::new(logger)),
            cleanup_notify,
            supervisor_stop_tx: RwLock::new(None),
            supervisor_handle: RwLock::new(None),
        })
    }

    async fn emit_log(&self, stream: LogStream, raw_line: &str) {
        let (proc_id, proc_name, with_ts) = {
            let cfg = self.config.read().await;
            (cfg.id, cfg.name.clone(), cfg.log_timestamps)
        };

        let formatted = if with_ts {
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            format!("[{ts}] {raw_line}")
        } else {
            raw_line.to_string()
        };

        let fallback_filename =
            daily_log_filename(&sanitize_filename(&proc_name), &current_local_date_str());

        let logger_arc = Arc::clone(&self.logger);
        let line_for_disk = formatted.clone();
        let write_outcome = tokio::task::spawn_blocking(move || {
            let mut guard = logger_arc
                .lock()
                .map_err(|_| anyhow!("Logger mutex poisoned"))?;
            guard.write_line(&line_for_disk)
        })
        .await;

        let active_filename = match write_outcome {
            Ok(Ok((fname, rolled_over))) => {
                if rolled_over {

                    self.cleanup_notify.notify_one();
                }
                fname
            }
            Ok(Err(err)) => {
                error!("Failed writing process daily log to disk: {err}");
                fallback_filename
            }
            Err(err) => {
                error!("Blocking daily log task panicked: {err}");
                fallback_filename
            }
        };

        let _ = self.log_tx.send(LogEvent {
            process_id: proc_id,
            process_name: proc_name,
            active_filename,
            stream,
            line: formatted,
        });
    }

    async fn snapshot(&self) -> ProcessSnapshot {
        let cfg = self.config.read().await.clone();
        let m = self.metrics.read().await;

        let uptime_secs = match (m.status, m.started_at) {
            (ProcessStatus::Online, Some(started)) => {
                (Utc::now() - started).num_seconds().max(0) as u64
            }
            _ => 0,
        };

        let active_log_file =
            daily_log_filename(&sanitize_filename(&cfg.name), &current_local_date_str());

        ProcessSnapshot {
            id: cfg.id,
            name: cfg.name,
            interpreter: cfg.interpreter,
            script: cfg.script,
            args: cfg.args,
            working_dir: cfg.working_dir,
            env_vars: cfg.env_vars,
            auto_start: cfg.auto_start,
            desired_state: cfg.desired_state,
            auto_restart: cfg.auto_restart,
            restart_delay_ms: cfg.restart_delay_ms,
            max_restarts: cfg.max_restarts,
            log_timestamps: cfg.log_timestamps,
            log_retention_days: cfg.log_retention_days,
            active_log_file,
            status: m.status,
            pid: m.pid,
            started_at: m.started_at,
            uptime_secs,
            restart_count: m.restart_count,
            cpu_usage: m.cpu_usage,
            memory_bytes: m.memory_bytes,
            last_exit_code: m.last_exit_code,
        }
    }
}

#[derive(Clone)]
pub struct ProcessManager {
    db: Database,
    log_dir: PathBuf,
    entries: Arc<RwLock<HashMap<i64, Arc<ManagedEntry>>>>,
    cleanup_notify: Arc<Notify>,
    background_shutdown_tx: Arc<watch::Sender<bool>>,
}

impl ProcessManager {

    pub async fn init(db: Database) -> Result<Self> {
        Self::init_with_log_dir(db, PathBuf::from(DEFAULT_LOG_DIR)).await
    }

    pub async fn init_with_log_dir(db: Database, log_dir: PathBuf) -> Result<Self> {
        if !log_dir.exists() {
            fs::create_dir_all(&log_dir)
                .with_context(|| format!("Failed to create log directory {}", log_dir.display()))?;
        }

        let cleanup_notify = Arc::new(Notify::new());
        let stored = db.list_processes().await?;
        let mut map = HashMap::with_capacity(stored.len());
        let mut autostart_ids = Vec::new();

        for cfg in stored {
            let id = cfg.id;
            let should_start = cfg.auto_start && cfg.desired_state.eq_ignore_ascii_case(DESIRED_STATE_RUNNING);
            let entry = Arc::new(ManagedEntry::new(
                cfg,
                &log_dir,
                Arc::clone(&cleanup_notify),
            )?);
            map.insert(id, entry);
            if should_start {
                autostart_ids.push(id);
            }
        }

        let (background_shutdown_tx, background_shutdown_rx) = watch::channel(false);

        let manager = Self {
            db,
            log_dir,
            entries: Arc::new(RwLock::new(map)),
            cleanup_notify,
            background_shutdown_tx: Arc::new(background_shutdown_tx),
        };

        if let Err(err) = manager.cleanup_expired_logs().await {
            warn!("Startup daily log retention cleanup warning: {err}");
        }

        manager.spawn_telemetry_task(background_shutdown_rx.clone());
        manager.spawn_retention_cleanup_worker(background_shutdown_rx);

        for id in autostart_ids {
            if let Err(err) = manager.start_process_internal(id, false).await {
                error!("Failed auto-starting process {id}: {err}");
            }
        }

        Ok(manager)
    }

    pub async fn create_process(
        &self,
        input: NewProcessConfig,
        start_immediately: bool,
    ) -> Result<ProcessSnapshot> {
        let initial_desired = if start_immediately {
            DESIRED_STATE_RUNNING
        } else {
            DESIRED_STATE_STOPPED
        };
        let has_custom_retention = input.log_retention_days.is_some();
        let created = self
            .db
            .create_process_with_desired_state(input, initial_desired)
            .await?;
        let id = created.id;

        let entry = Arc::new(ManagedEntry::new(
            created,
            &self.log_dir,
            Arc::clone(&self.cleanup_notify),
        )?);
        self.entries.write().await.insert(id, Arc::clone(&entry));

        if has_custom_retention {
            self.cleanup_notify.notify_one();
        }

        if start_immediately {
            self.start_process_internal(id, false).await?;
        }

        Ok(entry.snapshot().await)
    }

    pub async fn update_process(
        &self,
        id: i64,
        input: NewProcessConfig,
    ) -> Result<ProcessSnapshot> {
        let entry = self.get_entry(id).await?;
        let _guard = entry.lifecycle_lock.lock().await;
        let was_online = entry.metrics.read().await.status == ProcessStatus::Online;

        if was_online {
            self.stop_entry_locked(&entry, id, false).await?;
        }

        let updated = self.db.update_process(id, input).await?;

        let retention_changed = {
            let old_cfg = entry.config.read().await;
            let name_changed = old_cfg.name != updated.name;
            let ret_changed = old_cfg.log_retention_days != updated.log_retention_days;
            drop(old_cfg);

            if name_changed {
                if let Ok(new_logger) = DailyRotatingFileLogger::new(&self.log_dir, &updated.name) {
                    if let Ok(mut guard) = entry.logger.lock() {
                        *guard = new_logger;
                    }
                }
            }

            *entry.config.write().await = updated;
            ret_changed
        };

        if retention_changed {
            let _ = self.cleanup_expired_logs().await;
        }

        if was_online {
            self.start_entry_locked(&entry, id, false).await?;
        }

        Ok(entry.snapshot().await)
    }

    pub async fn delete_process(&self, id: i64) -> Result<()> {
        if let Ok(entry) = self.get_entry(id).await {
            let _guard = entry.lifecycle_lock.lock().await;
            let _ = self.stop_entry_locked(&entry, id, false).await;
        }
        self.entries.write().await.remove(&id);
        self.db.delete_process(id).await?;
        Ok(())
    }

    pub async fn start_process(&self, id: i64) -> Result<ProcessSnapshot> {
        self.start_process_internal(id, true).await
    }

    async fn start_process_internal(
        &self,
        id: i64,
        persist_desired_state: bool,
    ) -> Result<ProcessSnapshot> {
        let entry = self.get_entry(id).await?;
        let _guard = entry.lifecycle_lock.lock().await;
        self.start_entry_locked(&entry, id, persist_desired_state)
            .await
    }

    async fn start_entry_locked(
        &self,
        entry: &Arc<ManagedEntry>,
        id: i64,
        persist_desired_state: bool,
    ) -> Result<ProcessSnapshot> {
        if persist_desired_state {
            self.db
                .update_process_desired_state(id, DESIRED_STATE_RUNNING)
                .await?;
            entry.config.write().await.desired_state = DESIRED_STATE_RUNNING.to_string();
        }

        {
            let existing_handle = entry.supervisor_handle.read().await;
            if let Some(h) = existing_handle.as_ref() {
                if !h.is_finished() {
                    return Ok(entry.snapshot().await);
                }
            }
        }

        {
            let mut m = entry.metrics.write().await;
            m.restart_count = 0;
            m.last_exit_code = None;
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        *entry.supervisor_stop_tx.write().await = Some(stop_tx);

        let entry_clone = Arc::clone(entry);
        let db_clone = self.db.clone();
        let handle = tokio::spawn(async move {
            run_supervisor_loop(entry_clone, db_clone, stop_rx).await;
        });

        *entry.supervisor_handle.write().await = Some(handle);

        tokio::time::sleep(Duration::from_millis(80)).await;
        Ok(entry.snapshot().await)
    }

    pub async fn stop_process(&self, id: i64) -> Result<ProcessSnapshot> {
        self.stop_process_internal(id, true).await
    }

    async fn stop_process_internal(
        &self,
        id: i64,
        persist_desired_state: bool,
    ) -> Result<ProcessSnapshot> {
        let entry = self.get_entry(id).await?;
        let _guard = entry.lifecycle_lock.lock().await;
        self.stop_entry_locked(&entry, id, persist_desired_state)
            .await
    }

    async fn stop_entry_locked(
        &self,
        entry: &Arc<ManagedEntry>,
        id: i64,
        persist_desired_state: bool,
    ) -> Result<ProcessSnapshot> {
        if persist_desired_state {
            self.db
                .update_process_desired_state(id, DESIRED_STATE_STOPPED)
                .await?;
            entry.config.write().await.desired_state = DESIRED_STATE_STOPPED.to_string();
        }

        if let Some(stop_tx) = entry.supervisor_stop_tx.write().await.take() {
            let _ = stop_tx.send(true);
        }

        if let Some(handle) = entry.supervisor_handle.write().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(7), handle).await;
        }

        {
            let mut m = entry.metrics.write().await;
            m.status = ProcessStatus::Stopped;
            m.pid = None;
            m.started_at = None;
            m.cpu_usage = 0.0;
            m.memory_bytes = 0;
        }

        Ok(entry.snapshot().await)
    }

    pub async fn restart_process(&self, id: i64) -> Result<ProcessSnapshot> {
        let entry = self.get_entry(id).await?;
        let _guard = entry.lifecycle_lock.lock().await;
        self.stop_entry_locked(&entry, id, false).await?;
        self.start_entry_locked(&entry, id, true).await
    }

    pub async fn list_snapshots(&self) -> Vec<ProcessSnapshot> {
        let entries: Vec<Arc<ManagedEntry>> = {
            let map = self.entries.read().await;
            map.values().cloned().collect()
        };

        let mut snapshots = Vec::with_capacity(entries.len());
        for entry in entries {
            snapshots.push(entry.snapshot().await);
        }
        snapshots.sort_by_key(|s| s.id);
        snapshots
    }

    pub async fn get_snapshot(&self, id: i64) -> Result<ProcessSnapshot> {
        let entry = self.get_entry(id).await?;
        Ok(entry.snapshot().await)
    }

    pub async fn subscribe_logs(&self, id: i64) -> Result<broadcast::Receiver<LogEvent>> {
        let entry = self.get_entry(id).await?;
        Ok(entry.log_tx.subscribe())
    }

    pub async fn list_log_dates(&self, id: i64) -> Result<ProcessLogDates> {
        let entry = self.get_entry(id).await?;
        let proc_name = entry.config.read().await.name.clone();
        let safe_name = sanitize_filename(&proc_name);
        let log_dir = self.log_dir.clone();

        let today = current_local_date_str();
        let active_filename = daily_log_filename(&safe_name, &today);

        let dates = tokio::task::spawn_blocking(move || {
            list_process_daily_files(&log_dir, &safe_name)
                .into_iter()
                .map(|(_, date_str, _)| date_str)
                .collect::<Vec<_>>()
        })
        .await?;

        Ok(ProcessLogDates {
            process_id: id,
            process_name: proc_name,
            today,
            active_filename,
            dates,
        })
    }

    pub async fn read_logs_history(
        &self,
        id: i64,
        max_lines: usize,
        specific_date: Option<String>,
    ) -> Result<LogHistoryResult> {
        let entry = self.get_entry(id).await?;
        let proc_name = entry.config.read().await.name.clone();
        let safe_name = sanitize_filename(&proc_name);
        let log_dir = self.log_dir.clone();

        let normalized_date = match specific_date.map(|d| d.trim().to_string()) {
            Some(d) if !d.is_empty() => {
                NaiveDate::parse_from_str(&d, "%Y-%m-%d")
                    .with_context(|| format!("Invalid date format '{d}' (expected YYYY-MM-DD)"))?;
                Some(d)
            }
            _ => None,
        };

        tokio::task::spawn_blocking(move || {
            let today = current_local_date_str();
            let daily_files = list_process_daily_files(&log_dir, &safe_name);
            let dates: Vec<String> = daily_files.iter().map(|(_, ds, _)| ds.clone()).collect();

            if let Some(ref target_date) = normalized_date {
                let target_filename = daily_log_filename(&safe_name, target_date);
                let target_path = daily_log_path(&log_dir, &safe_name, target_date);
                let lines = tail_file_lines(&target_path, max_lines)?;
                let count = lines.len();

                return Ok(LogHistoryResult {
                    process_id: id,
                    process_name: proc_name,
                    today,
                    selected_date: normalized_date,
                    active_filename: target_filename,
                    dates,
                    count,
                    lines,
                });
            }

            let active_filename = daily_log_filename(&safe_name, &today);
            let mut remaining = max_lines;
            let mut chunks_newest_first: Vec<Vec<String>> = Vec::new();

            for (_, _, path) in &daily_files {
                if remaining == 0 {
                    break;
                }
                let lines = tail_file_lines(path, remaining)?;
                if !lines.is_empty() {
                    remaining = remaining.saturating_sub(lines.len());
                    chunks_newest_first.push(lines);
                }
            }

            chunks_newest_first.reverse();
            let combined: Vec<String> = chunks_newest_first.into_iter().flatten().collect();
            let count = combined.len();

            Ok(LogHistoryResult {
                process_id: id,
                process_name: proc_name,
                today,
                selected_date: None,
                active_filename,
                dates,
                count,
                lines: combined,
            })
        })
        .await?
    }

    pub async fn read_daily_log_bytes(
        &self,
        id: i64,
        date_opt: Option<String>,
    ) -> Result<(String, Vec<u8>)> {
        let entry = self.get_entry(id).await?;
        let proc_name = entry.config.read().await.name.clone();
        let safe_name = sanitize_filename(&proc_name);
        let log_dir = self.log_dir.clone();

        let target_date = match date_opt.map(|s| s.trim().to_string()) {
            Some(d) if !d.is_empty() => {
                if NaiveDate::parse_from_str(&d, "%Y-%m-%d").is_err() {
                    bail!("Invalid date '{d}' (expected YYYY-MM-DD)");
                }
                d
            }
            _ => current_local_date_str(),
        };

        tokio::task::spawn_blocking(move || {
            let filename = daily_log_filename(&safe_name, &target_date);
            let path = daily_log_path(&log_dir, &safe_name, &target_date);
            let bytes = if path.exists() {
                fs::read(&path)?
            } else {
                Vec::new()
            };
            Ok((filename, bytes))
        })
        .await?
    }

    pub async fn cleanup_expired_logs(&self) -> Result<usize> {
        let global_days = self
            .db
            .get_settings()
            .await
            .map(|s| s.log_retention_days)
            .unwrap_or(DEFAULT_LOG_RETENTION_DAYS)
            .clamp(1, 365);

        let processes = self.db.list_processes().await.unwrap_or_default();
        let mut overrides_by_safe_name: HashMap<String, i64> =
            HashMap::with_capacity(processes.len());

        for proc_cfg in processes {
            let effective = proc_cfg
                .log_retention_days
                .unwrap_or(global_days)
                .clamp(1, 365);
            overrides_by_safe_name
                .insert(sanitize_filename(&proc_cfg.name).to_ascii_lowercase(), effective);
        }

        let log_dir = self.log_dir.clone();
        let deleted_count = tokio::task::spawn_blocking(move || -> Result<usize> {
            if !log_dir.exists() {
                return Ok(0);
            }

            let today: NaiveDate = Local::now().date_naive();
            let mut removed = 0usize;

            for entry in fs::read_dir(&log_dir)?.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some((prefix, file_date)) = parse_daily_log_filename(fname) else {
                    continue;
                };

                let effective_days = overrides_by_safe_name
                    .get(&prefix.to_ascii_lowercase())
                    .copied()
                    .unwrap_or(global_days);

                let age_days = (today - file_date).num_days();
                if age_days >= effective_days {
                    match fs::remove_file(&path) {
                        Ok(()) => {
                            removed += 1;
                            info!(
                                "Pruned expired daily log '{}' (age={}d, retention={}d)",
                                fname, age_days, effective_days
                            );
                        }
                        Err(err) => {
                            warn!("Failed deleting expired log '{}': {err}", path.display());
                        }
                    }
                }
            }

            Ok(removed)
        })
        .await??;

        let _ = self.cleanup_expired_audit_logs().await;

        Ok(deleted_count)
    }

    pub async fn cleanup_expired_audit_logs(&self) -> Result<usize> {
        let audit_days = self
            .db
            .get_settings()
            .await
            .map(|s| s.audit_retention_days)
            .unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS)
            .clamp(1, 3650);

        let cutoff = (Utc::now() - chrono::Duration::days(audit_days)).to_rfc3339();
        let pruned = self.db.prune_audit_logs_older_than(cutoff).await?;
        if pruned > 0 {
            info!(
                "Pruned {} expired audit log entries (retention={}d)",
                pruned, audit_days
            );
        }
        Ok(pruned)
    }

    pub async fn shutdown_all(&self) {
        info!("Shutting down all WinPM managed processes...");
        let _ = self.background_shutdown_tx.send(true);

        let ids: Vec<i64> = self.entries.read().await.keys().copied().collect();
        for id in ids {
            if let Err(err) = self.stop_process_internal(id, false).await {
                warn!("Error stopping process {id} during shutdown: {err}");
            }
        }
    }

    async fn get_entry(&self, id: i64) -> Result<Arc<ManagedEntry>> {
        self.entries
            .read()
            .await
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!("Process ID {id} not found"))
    }

    fn spawn_retention_cleanup_worker(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let manager = self.clone();
        let notify = Arc::clone(&self.cleanup_notify);

        tokio::spawn(async move {
            let mut periodic = tokio::time::interval(Duration::from_secs(1800));
            periodic.tick().await;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = notify.notified() => {
                        if let Err(err) = manager.cleanup_expired_logs().await {
                            warn!("Rollover log retention cleanup failed: {err}");
                        }
                    }
                    _ = periodic.tick() => {
                        if let Err(err) = manager.cleanup_expired_logs().await {
                            warn!("Periodic log retention cleanup failed: {err}");
                        }
                    }
                }
            }
        });
    }

    fn spawn_telemetry_task(&self, mut shutdown_rx: watch::Receiver<bool>) {
        let entries_arc = Arc::clone(&self.entries);

        tokio::spawn(async move {
            let mut sys = System::new();
            let cpu_count = {
                sys.refresh_cpu_all();
                sys.cpus().len().max(1) as f32
            };

            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let active_entries: Vec<(Arc<ManagedEntry>, Pid)> = {
                            let map = entries_arc.read().await;
                            let mut active = Vec::new();
                            for entry in map.values() {
                                let m = entry.metrics.read().await;
                                if m.status == ProcessStatus::Online {
                                    if let Some(raw_pid) = m.pid {
                                        active.push((Arc::clone(entry), Pid::from_u32(raw_pid)));
                                    }
                                }
                            }
                            active
                        };

                        if active_entries.is_empty() {
                            continue;
                        }

                        let pids: Vec<Pid> = active_entries.iter().map(|(_, p)| *p).collect();
                        sys.refresh_processes(ProcessesToUpdate::Some(&pids), true);

                        for (entry, pid) in active_entries {
                            if let Some(proc_info) = sys.process(pid) {
                                let normalized_cpu = (proc_info.cpu_usage() / cpu_count).clamp(0.0, 100.0);
                                let mem_bytes = proc_info.memory();

                                let mut m = entry.metrics.write().await;
                                if m.status == ProcessStatus::Online && m.pid == Some(pid.as_u32()) {
                                    m.cpu_usage = (normalized_cpu * 100.0).round() / 100.0;
                                    m.memory_bytes = mem_bytes;
                                }
                            } else {
                                let mut m = entry.metrics.write().await;
                                if m.pid == Some(pid.as_u32()) {
                                    m.cpu_usage = 0.0;
                                    m.memory_bytes = 0;
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}

async fn run_supervisor_loop(
    entry: Arc<ManagedEntry>,
    db: Database,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut consecutive_failures: u64 = 0;

    loop {
        if *stop_rx.borrow() {
            break;
        }

        let cfg = entry.config.read().await.clone();

        let resolved_interpreter = match resolve_interpreter(&db, cfg.interpreter.as_deref()).await
        {
            Ok(interp) => interp,
            Err(err) => {
                entry
                    .emit_log(
                        LogStream::System,
                        &format!("[WinPM] Failed resolving runtime interpreter: {err}"),
                    )
                    .await;
                let mut m = entry.metrics.write().await;
                m.status = ProcessStatus::Errored;
                m.pid = None;
                break;
            }
        };

        let spawn_result = spawn_job_wrapped_child(&cfg, resolved_interpreter.as_deref());

        let (mut child, job) = match spawn_result {
            Ok(pair) => pair,
            Err(err) => {
                entry
                    .emit_log(
                        LogStream::System,
                        &format!("[WinPM] Spawn failed for '{}': {err}", cfg.name),
                    )
                    .await;

                consecutive_failures += 1;
                if !should_attempt_restart(&cfg, consecutive_failures) {
                    let mut m = entry.metrics.write().await;
                    m.status = ProcessStatus::Errored;
                    m.pid = None;
                    m.cpu_usage = 0.0;
                    m.memory_bytes = 0;
                    break;
                }

                let backoff = compute_backoff_ms(cfg.restart_delay_ms, consecutive_failures);
                entry
                    .emit_log(
                        LogStream::System,
                        &format!(
                            "[WinPM] Retrying spawn in {backoff}ms (attempt {consecutive_failures}/{})",
                            cfg.max_restarts
                        ),
                    )
                    .await;

                if wait_or_cancelled(backoff, &mut stop_rx).await {
                    break;
                }
                {
                    let mut m = entry.metrics.write().await;
                    m.restart_count += 1;
                }
                continue;
            }
        };

        let pid = child.id().unwrap_or(0);
        let spawn_instant = tokio::time::Instant::now();

        {
            let mut m = entry.metrics.write().await;
            m.status = ProcessStatus::Online;
            m.pid = if pid > 0 { Some(pid) } else { None };
            m.started_at = Some(Utc::now());
            m.cpu_usage = 0.0;
            m.memory_bytes = 0;
        }

        entry
            .emit_log(
                LogStream::System,
                &format!("[WinPM] Process '{}' started (PID {pid})", cfg.name),
            )
            .await;

        let stdout_task = child.stdout.take().map(|stdout| {
            let entry_out = Arc::clone(&entry);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    entry_out.emit_log(LogStream::Stdout, &line).await;
                }
            })
        });

        let stderr_task = child.stderr.take().map(|stderr| {
            let entry_err = Arc::clone(&entry);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    entry_err.emit_log(LogStream::Stderr, &line).await;
                }
            })
        });

        let user_stopped: bool;
        let exit_code: Option<i32>;

        tokio::select! {
            _ = stop_rx.changed() => {
                user_stopped = true;
                exit_code = None;
                let mut exited_gracefully = false;
                if pid > 0 && try_send_graceful_ctrl_break(pid) {
                    if tokio::time::timeout(
                        Duration::from_millis(GRACEFUL_STOP_TIMEOUT_MS),
                        child.wait(),
                    )
                    .await
                    .is_ok()
                    {
                        exited_gracefully = true;
                    }
                }
                if let Err(err) = job.terminate(1) {
                    if !exited_gracefully {
                        warn!("JobObject::terminate warning for '{}': {err}", cfg.name);
                    }
                }
                if !exited_gracefully {
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                }
            }
            wait_res = child.wait() => {
                user_stopped = *stop_rx.borrow();
                exit_code = match wait_res {
                    Ok(status) => status.code(),
                    Err(err) => {
                        error!("Error waiting on child '{}': {err}", cfg.name);
                        None
                    }
                };
                let _ = job.terminate(exit_code.unwrap_or(1) as u32);
            }
        }

        drop(job);

        if let Some(t) = stdout_task {
            let _ = tokio::time::timeout(Duration::from_millis(500), t).await;
        }
        if let Some(t) = stderr_task {
            let _ = tokio::time::timeout(Duration::from_millis(500), t).await;
        }

        if user_stopped {
            entry
                .emit_log(
                    LogStream::System,
                    &format!("[WinPM] Process '{}' stopped by operator", cfg.name),
                )
                .await;
            let mut m = entry.metrics.write().await;
            m.status = ProcessStatus::Stopped;
            m.pid = None;
            m.started_at = None;
            m.cpu_usage = 0.0;
            m.memory_bytes = 0;
            break;
        }

        {
            let mut m = entry.metrics.write().await;
            m.pid = None;
            m.cpu_usage = 0.0;
            m.memory_bytes = 0;
            m.last_exit_code = exit_code;
        }

        entry
            .emit_log(
                LogStream::System,
                &format!(
                    "[WinPM] Process '{}' exited unexpectedly (code: {:?})",
                    cfg.name, exit_code
                ),
            )
            .await;

        if spawn_instant.elapsed() >= Duration::from_secs(60) {
            consecutive_failures = 0;
        }
        consecutive_failures += 1;

        let latest_cfg = entry.config.read().await.clone();
        if !should_attempt_restart(&latest_cfg, consecutive_failures) {
            let final_status = if exit_code == Some(0) && !latest_cfg.auto_restart {
                ProcessStatus::Stopped
            } else {
                ProcessStatus::Errored
            };

            entry
                .emit_log(
                    LogStream::System,
                    &format!(
                        "[WinPM] Process '{}' marked {:?} (auto_restart={}, consecutive_failures={}/{})",
                        latest_cfg.name,
                        final_status,
                        latest_cfg.auto_restart,
                        consecutive_failures,
                        latest_cfg.max_restarts
                    ),
                )
                .await;

            let mut m = entry.metrics.write().await;
            m.status = final_status;
            m.started_at = None;
            break;
        }

        let backoff_ms = compute_backoff_ms(latest_cfg.restart_delay_ms, consecutive_failures);
        entry
            .emit_log(
                LogStream::System,
                &format!(
                    "[WinPM] Auto-restarting '{}' in {}ms (attempt {}/{})",
                    latest_cfg.name, backoff_ms, consecutive_failures, latest_cfg.max_restarts
                ),
            )
            .await;

        if wait_or_cancelled(backoff_ms, &mut stop_rx).await {
            let mut m = entry.metrics.write().await;
            m.status = ProcessStatus::Stopped;
            m.started_at = None;
            break;
        }

        {
            let mut m = entry.metrics.write().await;
            m.restart_count += 1;
        }
    }
}

async fn resolve_interpreter(db: &Database, raw: Option<&str>) -> Result<Option<String>> {
    let trimmed = match raw.map(str::trim) {
        Some(s) if !s.is_empty() => s,
        _ => return Ok(None),
    };

    if let Some(rt) = db.get_runtime_by_name(trimmed.to_string()).await? {
        return Ok(Some(rt.path));
    }

    Ok(Some(trimmed.to_string()))
}

fn spawn_job_wrapped_child(
    cfg: &ProcessConfig,
    interpreter: Option<&str>,
) -> Result<(tokio::process::Child, JobObject)> {
    let job = JobObject::new()?;

    let (program, mut full_args): (String, Vec<String>) = match interpreter {
        Some(interp) if !interp.trim().is_empty() => {
            let mut v = Vec::with_capacity(1 + cfg.args.len());
            v.push(cfg.script.clone());
            v.extend(cfg.args.iter().cloned());
            (interp.to_string(), v)
        }
        _ => (cfg.script.clone(), cfg.args.clone()),
    };

    let (actual_program, actual_args) = if is_batch_script(&program) {
        let mut cmd_args = Vec::with_capacity(2 + full_args.len());
        cmd_args.push("/C".to_string());
        cmd_args.push(program);
        cmd_args.append(&mut full_args);
        ("cmd.exe".to_string(), cmd_args)
    } else {
        (program, full_args)
    };

    let mut cmd = Command::new(&actual_program);
    cmd.args(&actual_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .kill_on_drop(true);

    if !cfg.working_dir.trim().is_empty() {
        cmd.current_dir(&cfg.working_dir);
    }

    let merged_env = build_child_environment(&cfg.env_vars, interpreter);
    cmd.env_clear();
    cmd.envs(merged_env);

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "Failed to spawn executable '{}' in working_dir '{}'",
            actual_program, cfg.working_dir
        )
    })?;

    if let Err(err) = job.assign_child(&child) {
        let _ = child.start_kill();
        return Err(err);
    }

    Ok((child, job))
}

fn is_batch_script(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    lower.ends_with(".cmd") || lower.ends_with(".bat")
}

fn build_child_environment(
    custom_env: &HashMap<String, String>,
    interpreter: Option<&str>,
) -> HashMap<String, String> {
    let mut env_map: HashMap<String, String> = env::vars().collect();

    let mut path_key = env_map
        .keys()
        .find(|k| k.eq_ignore_ascii_case("PATH"))
        .cloned()
        .unwrap_or_else(|| "Path".to_string());

    for (k, v) in custom_env {
        if k.eq_ignore_ascii_case("PATH") {
            env_map.remove(&path_key);
            path_key = k.clone();
        }
        env_map.insert(k.clone(), v.clone());
    }

    if let Some(interp_str) = interpreter {
        let interp_path = Path::new(interp_str);
        if let Some(parent) = interp_path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_str = parent.to_string_lossy();
                let current_path = env_map.get(&path_key).cloned().unwrap_or_default();
                let updated_path = if current_path.is_empty() {
                    parent_str.into_owned()
                } else {
                    format!("{parent_str};{current_path}")
                };
                env_map.insert(path_key, updated_path);
            }
        }
    }

    env_map
}

fn should_attempt_restart(cfg: &ProcessConfig, consecutive_failures: u64) -> bool {
    if !cfg.auto_restart {
        return false;
    }
    if cfg.max_restarts < 0 {
        return true;
    }
    consecutive_failures <= (cfg.max_restarts as u64)
}

fn compute_backoff_ms(base_delay_ms: i64, attempt: u64) -> u64 {
    let base = (base_delay_ms.max(100)) as u64;
    let shift = attempt.saturating_sub(1).min(16) as u32;
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    base.saturating_mul(factor).min(MAX_BACKOFF_MS)
}

async fn wait_or_cancelled(delay_ms: u64, stop_rx: &mut watch::Receiver<bool>) -> bool {
    if *stop_rx.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => *stop_rx.borrow(),
        _ = stop_rx.changed() => true,
    }
}

fn tail_file_lines(path: &Path, max_lines: usize) -> Result<Vec<String>> {
    if max_lines == 0 || !path.exists() {
        return Ok(Vec::new());
    }

    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(Vec::new());
    }

    let estimated_bytes = (max_lines as u64).saturating_mul(256).clamp(256 * 1024, 16 * 1024 * 1024);
    let window: u64 = len.min(estimated_bytes);
    file.seek(SeekFrom::End(-(window as i64)))?;

    let mut buf = Vec::with_capacity(window as usize);
    file.read_to_end(&mut buf)?;

    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(String::from).collect();

    if window < len && !lines.is_empty() {
        lines.remove(0);
    }

    if lines.len() > max_lines {
        let start = lines.len() - max_lines;
        Ok(lines.split_off(start))
    } else {
        Ok(lines)
    }
}

fn try_send_graceful_ctrl_break(pid: u32) -> bool {
    use windows::Win32::System::Console::{
        AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, GetConsoleCP, SetConsoleCtrlHandler,
        CTRL_BREAK_EVENT,
    };

    if pid == 0 {
        return false;
    }

    let _guard = CONSOLE_OP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    unsafe {
        let has_console = GetConsoleCP() != 0;

        if has_console {
            let _ = SetConsoleCtrlHandler(None, true);
            let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid).is_ok();
            let _ = SetConsoleCtrlHandler(None, false);
            sent
        } else {
            if AttachConsole(pid).is_err() {
                return false;
            }
            let _ = SetConsoleCtrlHandler(None, true);
            let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid).is_ok();
            let _ = FreeConsole();
            let _ = SetConsoleCtrlHandler(None, false);
            sent
        }
    }
}
