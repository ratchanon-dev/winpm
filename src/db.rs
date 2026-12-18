use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_DB_DIR: &str = r"C:\ProgramData\WinPM";
pub const DEFAULT_DB_PATH: &str = r"C:\ProgramData\WinPM\winpm.db";
pub const DEFAULT_LOG_RETENTION_DAYS: i64 = 10;
pub const DEFAULT_AUDIT_RETENTION_DAYS: i64 = 90;
pub const DEFAULT_PASS_AUTH_ENABLED: bool = true;
pub const DEFAULT_BACKUP_DIR: &str = r"C:\ProgramData\WinPM\backups";
const SETTING_LOG_RETENTION_DAYS: &str = "log_retention_days";
const SETTING_AUDIT_RETENTION_DAYS: &str = "audit_retention_days";
const SETTING_PASS_AUTH_ENABLED: &str = "pass_auth_enabled";

pub const DESIRED_STATE_RUNNING: &str = "running";
pub const DESIRED_STATE_STOPPED: &str = "stopped";

#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("I/O error creating database directory: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Password hashing error: {0}")]
    Hash(String),

    #[error("Blocking task join error: {0}")]
    Join(#[from] tokio::task::JoinError),

    #[error("Invalid role: {0}")]
    InvalidRole(String),

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Entity not found: {0}")]
    NotFound(String),

    #[error("Mutex poisoned")]
    LockPoisoned,
}

pub type DbResult<T> = Result<T, DbError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Admin,
    Operator,
    Viewer,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "Admin",
            Role::Operator => "Operator",
            Role::Viewer => "Viewer",
        }
    }

    pub fn can_operate(&self) -> bool {
        matches!(self, Role::Admin | Role::Operator)
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

impl FromStr for Role {
    type Err = DbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Admin" => Ok(Role::Admin),
            "Operator" => Ok(Role::Operator),
            "Viewer" => Ok(Role::Viewer),
            other => Err(DbError::InvalidRole(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub log_retention_days: i64,
    pub audit_retention_days: i64,
    pub pass_auth_enabled: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            log_retention_days: DEFAULT_LOG_RETENTION_DAYS,
            audit_retention_days: DEFAULT_AUDIT_RETENTION_DAYS,
            pass_auth_enabled: DEFAULT_PASS_AUTH_ENABLED,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessConfig {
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
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewProcessConfig {
    pub name: String,
    pub interpreter: Option<String>,
    pub script: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub working_dir: String,
    #[serde(default)]
    pub env_vars: HashMap<String, String>,
    #[serde(default = "default_true")]
    pub auto_start: bool,
    #[serde(default = "default_true")]
    pub auto_restart: bool,
    #[serde(default = "default_restart_delay")]
    pub restart_delay_ms: i64,
    #[serde(default = "default_max_restarts")]
    pub max_restarts: i64,
    #[serde(default = "default_true")]
    pub log_timestamps: bool,
    #[serde(default)]
    pub log_retention_days: Option<i64>,
}

fn default_true() -> bool {
    true
}
fn default_restart_delay() -> i64 {
    2000
}
fn default_max_restarts() -> i64 {
    10
}

fn parse_env_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_setting_bool(raw: &str, default_val: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => true,
        "false" | "0" | "no" => false,
        _ => default_val,
    }
}

pub fn normalize_desired_state(raw: &str) -> &'static str {
    if raw.trim().eq_ignore_ascii_case(DESIRED_STATE_STOPPED) {
        DESIRED_STATE_STOPPED
    } else {
        DESIRED_STATE_RUNNING
    }
}

fn normalize_db_compare_path(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir().unwrap_or_default().join(path)
        };
        match (abs.parent(), abs.file_name()) {
            (Some(parent), Some(name)) => fs::canonicalize(parent)
                .unwrap_or_else(|_| parent.to_path_buf())
                .join(name),
            _ => abs,
        }
    });
    let raw = resolved.to_string_lossy().replace('/', "\\");
    raw.trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Runtime {
    pub id: i64,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewRuntime {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: Role,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    pub id: i64,
    pub timestamp: String,
    pub username: String,
    pub action: String,
    pub target_process: Option<String>,
    pub details: Option<String>,
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    db_path: PathBuf,
}

impl Database {

    pub fn init_default() -> DbResult<Self> {
        Self::init(DEFAULT_DB_PATH)
    }

    pub fn init<P: AsRef<Path>>(path: P) -> DbResult<Self> {
        let db_path = path.as_ref().to_path_buf();

        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(&db_path)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
        };

        db.run_migrations()?;
        db.seed_default_admin()?;

        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.db_path
    }

    async fn execute_blocking<F, T>(&self, f: F) -> DbResult<T>
    where
        F: FnOnce(&Connection) -> DbResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn_arc = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let guard = conn_arc.lock().map_err(|_| DbError::LockPoisoned)?;
            f(&guard)
        })
        .await?
    }

    fn run_migrations(&self) -> DbResult<()> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS processes (
                id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                name               TEXT NOT NULL UNIQUE,
                interpreter        TEXT,
                script             TEXT NOT NULL,
                args               TEXT NOT NULL DEFAULT '[]',
                working_dir        TEXT NOT NULL,
                env_vars           TEXT NOT NULL DEFAULT '{}',
                auto_start         INTEGER NOT NULL DEFAULT 1,
                desired_state      TEXT NOT NULL DEFAULT 'running',
                auto_restart       INTEGER NOT NULL DEFAULT 1,
                restart_delay_ms   INTEGER NOT NULL DEFAULT 2000,
                max_restarts       INTEGER NOT NULL DEFAULT 10,
                log_timestamps     INTEGER NOT NULL DEFAULT 1,
                log_retention_days INTEGER,
                created_at         TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS runtimes (
                id   INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                path TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL CHECK(role IN ('Admin', 'Operator', 'Viewer')),
                created_at    TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp      TEXT NOT NULL,
                username       TEXT NOT NULL,
                action         TEXT NOT NULL,
                target_process TEXT,
                details        TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_processes_name ON processes(name);",
        )?;

        let existing_cols = {
            let mut stmt = conn.prepare("PRAGMA table_info(processes)")?;
            let cols = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            cols
        };

        let has_retention_col = existing_cols
            .iter()
            .any(|c| c.eq_ignore_ascii_case("log_retention_days"));

        if !has_retention_col {
            conn.execute(
                "ALTER TABLE processes ADD COLUMN log_retention_days INTEGER",
                [],
            )?;
        }

        let has_desired_state_col = existing_cols
            .iter()
            .any(|c| c.eq_ignore_ascii_case("desired_state"));

        if !has_desired_state_col {
            conn.execute(
                "ALTER TABLE processes ADD COLUMN desired_state TEXT NOT NULL DEFAULT 'running'",
                [],
            )?;
        }

        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
            params![
                SETTING_LOG_RETENTION_DAYS,
                DEFAULT_LOG_RETENTION_DAYS.to_string()
            ],
        )?;

        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
            params![
                SETTING_AUDIT_RETENTION_DAYS,
                DEFAULT_AUDIT_RETENTION_DAYS.to_string()
            ],
        )?;

        let initial_pass_auth = std::env::var("WINPM_PASS_AUTH_ENABLED")
            .ok()
            .and_then(|v| parse_env_bool(&v))
            .unwrap_or(DEFAULT_PASS_AUTH_ENABLED);

        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)",
            params![
                SETTING_PASS_AUTH_ENABLED,
                if initial_pass_auth { "true" } else { "false" }
            ],
        )?;

        Ok(())
    }

    fn seed_default_admin(&self) -> DbResult<()> {
        let conn = self.conn.lock().map_err(|_| DbError::LockPoisoned)?;

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;

        if count == 0 {
            let password_hash = Self::hash_password("admin123")?;
            let now = Utc::now().to_rfc3339();

            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params!["admin", password_hash, Role::Admin.as_str(), now],
            )?;

            conn.execute(
                "INSERT INTO audit_logs (timestamp, username, action, target_process, details)
                 VALUES (?1, ?2, ?3, NULL, ?4)",
                params![
                    now,
                    "system",
                    "SEED_ADMIN",
                    "Seeded default admin account on initial database creation"
                ],
            )?;
        }

        Ok(())
    }

    pub fn hash_password(plain: &str) -> DbResult<String> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        argon2
            .hash_password(plain.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| DbError::Hash(e.to_string()))
    }

    pub fn verify_password(plain: &str, hash: &str) -> DbResult<bool> {
        let parsed_hash = PasswordHash::new(hash).map_err(|e| DbError::Hash(e.to_string()))?;
        Ok(Argon2::default()
            .verify_password(plain.as_bytes(), &parsed_hash)
            .is_ok())
    }

    fn read_settings_sync(conn: &Connection) -> DbResult<AppSettings> {
        let raw_days: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![SETTING_LOG_RETENTION_DAYS],
                |row| row.get(0),
            )
            .optional()?;

        let days = raw_days
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|d| (1..=365).contains(d))
            .unwrap_or(DEFAULT_LOG_RETENTION_DAYS);

        let raw_pass_auth: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![SETTING_PASS_AUTH_ENABLED],
                |row| row.get(0),
            )
            .optional()?;

        let raw_audit_days: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![SETTING_AUDIT_RETENTION_DAYS],
                |row| row.get(0),
            )
            .optional()?;

        let audit_retention_days = raw_audit_days
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|d| (1..=3650).contains(d))
            .unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS);

        let pass_auth_enabled = raw_pass_auth
            .map(|v| parse_setting_bool(&v, DEFAULT_PASS_AUTH_ENABLED))
            .unwrap_or(DEFAULT_PASS_AUTH_ENABLED);

        Ok(AppSettings {
            log_retention_days: days,
            audit_retention_days,
            pass_auth_enabled,
        })
    }

    pub async fn get_settings(&self) -> DbResult<AppSettings> {
        self.execute_blocking(Self::read_settings_sync).await
    }

    pub async fn is_pass_auth_enabled(&self) -> DbResult<bool> {
        let settings = self.get_settings().await?;
        Ok(settings.pass_auth_enabled)
    }

    pub async fn update_settings(
        &self,
        days: Option<i64>,
        audit_days: Option<i64>,
        pass_auth_enabled: Option<bool>,
    ) -> DbResult<AppSettings> {
        if let Some(d) = days {
            if !(1..=365).contains(&d) {
                return Err(DbError::Validation(
                    "log_retention_days must be between 1 and 365".to_string(),
                ));
            }
        }
        if let Some(ad) = audit_days {
            if !(1..=3650).contains(&ad) {
                return Err(DbError::Validation(
                    "audit_retention_days must be between 1 and 3650".to_string(),
                ));
            }
        }

        self.execute_blocking(move |conn| {
            if let Some(d) = days {
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![SETTING_LOG_RETENTION_DAYS, d.to_string()],
                )?;
            }

            if let Some(ad) = audit_days {
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![SETTING_AUDIT_RETENTION_DAYS, ad.to_string()],
                )?;
            }

            if let Some(enabled) = pass_auth_enabled {
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![
                        SETTING_PASS_AUTH_ENABLED,
                        if enabled { "true" } else { "false" }
                    ],
                )?;
            }

            Self::read_settings_sync(conn)
        })
        .await
    }

    pub async fn update_log_retention_days(&self, days: i64) -> DbResult<AppSettings> {
        self.update_settings(Some(days), None, None).await
    }

    pub async fn backup_to_file(&self, output_path: Option<PathBuf>) -> DbResult<(PathBuf, u64)> {
        let dest = match output_path {
            Some(p) => p,
            None => {
                let ts = Utc::now().format("%Y%m%d-%H%M%S");
                PathBuf::from(DEFAULT_BACKUP_DIR).join(format!("winpm-backup-{ts}.db"))
            }
        };

        let live_db_path = self.db_path.clone();

        self.execute_blocking(move |conn| {
            if let Some(parent) = dest.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    fs::create_dir_all(parent)?;
                }
            }
            if normalize_db_compare_path(&dest) == normalize_db_compare_path(&live_db_path) {
                return Err(DbError::Validation(
                    "Backup destination cannot overwrite the live database file".to_string(),
                ));
            }
            if dest.exists() {
                fs::remove_file(&dest)?;
            }
            let dest_str = dest.to_string_lossy().into_owned();
            conn.execute("VACUUM INTO ?1", params![dest_str])?;
            let size_bytes = fs::metadata(&dest)?.len();
            Ok((dest, size_bytes))
        })
        .await
    }

    fn map_process_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessConfig> {
        let args_raw: String = row.get("args")?;
        let env_raw: String = row.get("env_vars")?;

        let args: Vec<String> = serde_json::from_str(&args_raw).unwrap_or_else(|_| {
            if args_raw.trim().is_empty() {
                Vec::new()
            } else {
                args_raw.split_whitespace().map(String::from).collect()
            }
        });

        let env_vars: HashMap<String, String> =
            serde_json::from_str(&env_raw).unwrap_or_default();

        let raw_desired: Option<String> = row.get("desired_state").ok();
        let desired_state = raw_desired
            .as_deref()
            .map(normalize_desired_state)
            .unwrap_or(DESIRED_STATE_RUNNING)
            .to_string();

        Ok(ProcessConfig {
            id: row.get("id")?,
            name: row.get("name")?,
            interpreter: row.get("interpreter")?,
            script: row.get("script")?,
            args,
            working_dir: row.get("working_dir")?,
            env_vars,
            auto_start: row.get::<_, i64>("auto_start")? != 0,
            desired_state,
            auto_restart: row.get::<_, i64>("auto_restart")? != 0,
            restart_delay_ms: row.get("restart_delay_ms")?,
            max_restarts: row.get("max_restarts")?,
            log_timestamps: row.get::<_, i64>("log_timestamps")? != 0,
            log_retention_days: row.get("log_retention_days")?,
            created_at: row.get("created_at")?,
        })
    }

    pub async fn create_process(&self, input: NewProcessConfig) -> DbResult<ProcessConfig> {
        let initial_state = if input.auto_start {
            DESIRED_STATE_RUNNING
        } else {
            DESIRED_STATE_STOPPED
        };
        self.create_process_with_desired_state(input, initial_state)
            .await
    }

    pub async fn create_process_with_desired_state(
        &self,
        input: NewProcessConfig,
        desired_state: &str,
    ) -> DbResult<ProcessConfig> {
        if let Some(days) = input.log_retention_days {
            if !(1..=365).contains(&days) {
                return Err(DbError::Validation(
                    "log_retention_days override must be between 1 and 365".to_string(),
                ));
            }
        }

        let normalized_state = normalize_desired_state(desired_state).to_string();

        self.execute_blocking(move |conn| {
            let args_json = serde_json::to_string(&input.args)?;
            let env_json = serde_json::to_string(&input.env_vars)?;
            let now = Utc::now().to_rfc3339();

            conn.execute(
                "INSERT INTO processes (
                    name, interpreter, script, args, working_dir, env_vars,
                    auto_start, desired_state, auto_restart, restart_delay_ms, max_restarts,
                    log_timestamps, log_retention_days, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    input.name,
                    input.interpreter,
                    input.script,
                    args_json,
                    input.working_dir,
                    env_json,
                    i64::from(input.auto_start),
                    normalized_state,
                    i64::from(input.auto_restart),
                    input.restart_delay_ms,
                    input.max_restarts,
                    i64::from(input.log_timestamps),
                    input.log_retention_days,
                    now,
                ],
            )?;

            let id = conn.last_insert_rowid();
            let proc_cfg = conn.query_row(
                "SELECT * FROM processes WHERE id = ?1",
                params![id],
                Self::map_process_row,
            )?;

            Ok(proc_cfg)
        })
        .await
    }

    pub async fn update_process_desired_state(
        &self,
        id: i64,
        desired_state: &str,
    ) -> DbResult<()> {
        let normalized = normalize_desired_state(desired_state).to_string();
        self.execute_blocking(move |conn| {
            let affected = conn.execute(
                "UPDATE processes SET desired_state = ?1 WHERE id = ?2",
                params![normalized, id],
            )?;
            if affected == 0 {
                return Err(DbError::NotFound(format!("Process ID {id}")));
            }
            Ok(())
        })
        .await
    }

    pub async fn list_processes(&self) -> DbResult<Vec<ProcessConfig>> {
        self.execute_blocking(|conn| {
            let mut stmt = conn.prepare("SELECT * FROM processes ORDER BY id ASC")?;
            let rows = stmt
                .query_map([], Self::map_process_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn list_autostart_processes(&self) -> DbResult<Vec<ProcessConfig>> {
        self.execute_blocking(|conn| {
            let mut stmt =
                conn.prepare("SELECT * FROM processes WHERE auto_start = 1 AND desired_state = 'running' ORDER BY id ASC")?;
            let rows = stmt
                .query_map([], Self::map_process_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn get_process_by_id(&self, id: i64) -> DbResult<Option<ProcessConfig>> {
        self.execute_blocking(move |conn| {
            let proc_cfg = conn
                .query_row(
                    "SELECT * FROM processes WHERE id = ?1",
                    params![id],
                    Self::map_process_row,
                )
                .optional()?;
            Ok(proc_cfg)
        })
        .await
    }

    pub async fn get_process_by_name(&self, name: String) -> DbResult<Option<ProcessConfig>> {
        self.execute_blocking(move |conn| {
            let proc_cfg = conn
                .query_row(
                    "SELECT * FROM processes WHERE name = ?1",
                    params![name],
                    Self::map_process_row,
                )
                .optional()?;
            Ok(proc_cfg)
        })
        .await
    }

    pub async fn update_process(
        &self,
        id: i64,
        input: NewProcessConfig,
    ) -> DbResult<ProcessConfig> {
        if let Some(days) = input.log_retention_days {
            if !(1..=365).contains(&days) {
                return Err(DbError::Validation(
                    "log_retention_days override must be between 1 and 365".to_string(),
                ));
            }
        }

        self.execute_blocking(move |conn| {
            let args_json = serde_json::to_string(&input.args)?;
            let env_json = serde_json::to_string(&input.env_vars)?;

            let affected = conn.execute(
                "UPDATE processes SET
                    name = ?1,
                    interpreter = ?2,
                    script = ?3,
                    args = ?4,
                    working_dir = ?5,
                    env_vars = ?6,
                    auto_start = ?7,
                    auto_restart = ?8,
                    restart_delay_ms = ?9,
                    max_restarts = ?10,
                    log_timestamps = ?11,
                    log_retention_days = ?12
                 WHERE id = ?13",
                params![
                    input.name,
                    input.interpreter,
                    input.script,
                    args_json,
                    input.working_dir,
                    env_json,
                    i64::from(input.auto_start),
                    i64::from(input.auto_restart),
                    input.restart_delay_ms,
                    input.max_restarts,
                    i64::from(input.log_timestamps),
                    input.log_retention_days,
                    id,
                ],
            )?;

            if affected == 0 {
                return Err(DbError::NotFound(format!("Process ID {id}")));
            }

            let updated = conn.query_row(
                "SELECT * FROM processes WHERE id = ?1",
                params![id],
                Self::map_process_row,
            )?;

            Ok(updated)
        })
        .await
    }

    pub async fn delete_process(&self, id: i64) -> DbResult<bool> {
        self.execute_blocking(move |conn| {
            let affected = conn.execute("DELETE FROM processes WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn create_runtime(&self, input: NewRuntime) -> DbResult<Runtime> {
        self.execute_blocking(move |conn| {
            conn.execute(
                "INSERT INTO runtimes (name, path) VALUES (?1, ?2)",
                params![input.name, input.path],
            )?;
            let id = conn.last_insert_rowid();
            Ok(Runtime {
                id,
                name: input.name,
                path: input.path,
            })
        })
        .await
    }

    pub async fn list_runtimes(&self) -> DbResult<Vec<Runtime>> {
        self.execute_blocking(|conn| {
            let mut stmt = conn.prepare("SELECT id, name, path FROM runtimes ORDER BY name ASC")?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(Runtime {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        path: row.get(2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn get_runtime_by_id(&self, id: i64) -> DbResult<Option<Runtime>> {
        self.execute_blocking(move |conn| {
            let rt = conn
                .query_row(
                    "SELECT id, name, path FROM runtimes WHERE id = ?1",
                    params![id],
                    |row| {
                        Ok(Runtime {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            path: row.get(2)?,
                        })
                    },
                )
                .optional()?;
            Ok(rt)
        })
        .await
    }

    pub async fn get_runtime_by_name(&self, name: String) -> DbResult<Option<Runtime>> {
        self.execute_blocking(move |conn| {
            let rt = conn
                .query_row(
                    "SELECT id, name, path FROM runtimes WHERE name = ?1",
                    params![name],
                    |row| {
                        Ok(Runtime {
                            id: row.get(0)?,
                            name: row.get(1)?,
                            path: row.get(2)?,
                        })
                    },
                )
                .optional()?;
            Ok(rt)
        })
        .await
    }

    pub async fn update_runtime(&self, id: i64, input: NewRuntime) -> DbResult<Runtime> {
        self.execute_blocking(move |conn| {
            let affected = conn.execute(
                "UPDATE runtimes SET name = ?1, path = ?2 WHERE id = ?3",
                params![input.name, input.path, id],
            )?;

            if affected == 0 {
                return Err(DbError::NotFound(format!("Runtime ID {id}")));
            }

            Ok(Runtime {
                id,
                name: input.name,
                path: input.path,
            })
        })
        .await
    }

    pub async fn delete_runtime(&self, id: i64) -> DbResult<bool> {
        self.execute_blocking(move |conn| {
            let affected = conn.execute("DELETE FROM runtimes WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    fn map_user_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
        let role_str: String = row.get("role")?;
        let role = Role::from_str(&role_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                3,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })?;

        Ok(User {
            id: row.get("id")?,
            username: row.get("username")?,
            password_hash: row.get("password_hash")?,
            role,
            created_at: row.get("created_at")?,
        })
    }

    pub async fn create_user(
        &self,
        username: String,
        plain_password: String,
        role: Role,
    ) -> DbResult<User> {
        self.execute_blocking(move |conn| {
            let password_hash = Self::hash_password(&plain_password)?;
            let now = Utc::now().to_rfc3339();

            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![username, password_hash, role.as_str(), now],
            )?;

            let id = conn.last_insert_rowid();
            Ok(User {
                id,
                username,
                password_hash,
                role,
                created_at: now,
            })
        })
        .await
    }

    pub async fn list_users(&self) -> DbResult<Vec<User>> {
        self.execute_blocking(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, username, password_hash, role, created_at FROM users ORDER BY id ASC",
            )?;
            let rows = stmt
                .query_map([], Self::map_user_row)?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .await
    }

    pub async fn get_user_by_id(&self, id: i64) -> DbResult<Option<User>> {
        self.execute_blocking(move |conn| {
            let user = conn
                .query_row(
                    "SELECT id, username, password_hash, role, created_at FROM users WHERE id = ?1",
                    params![id],
                    Self::map_user_row,
                )
                .optional()?;
            Ok(user)
        })
        .await
    }

    pub async fn get_user_by_username(&self, username: String) -> DbResult<Option<User>> {
        self.execute_blocking(move |conn| {
            let user = conn
                .query_row(
                    "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?1",
                    params![username],
                    Self::map_user_row,
                )
                .optional()?;
            Ok(user)
        })
        .await
    }

    pub async fn verify_user_credentials(
        &self,
        username: String,
        plain_password: String,
    ) -> DbResult<Option<User>> {
        self.execute_blocking(move |conn| {
            let user_opt = conn
                .query_row(
                    "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?1",
                    params![username],
                    Self::map_user_row,
                )
                .optional()?;

            if let Some(user) = user_opt {
                if Self::verify_password(&plain_password, &user.password_hash)? {
                    return Ok(Some(user));
                }
            }
            Ok(None)
        })
        .await
    }

    pub async fn update_user_password(&self, id: i64, new_plain_password: String) -> DbResult<()> {
        self.execute_blocking(move |conn| {
            let new_hash = Self::hash_password(&new_plain_password)?;
            let affected = conn.execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                params![new_hash, id],
            )?;
            if affected == 0 {
                return Err(DbError::NotFound(format!("User ID {id}")));
            }
            Ok(())
        })
        .await
    }

    pub async fn update_user_role(&self, id: i64, role: Role) -> DbResult<()> {
        self.execute_blocking(move |conn| {
            let affected = conn.execute(
                "UPDATE users SET role = ?1 WHERE id = ?2",
                params![role.as_str(), id],
            )?;
            if affected == 0 {
                return Err(DbError::NotFound(format!("User ID {id}")));
            }
            Ok(())
        })
        .await
    }

    pub async fn delete_user(&self, id: i64) -> DbResult<bool> {
        self.execute_blocking(move |conn| {
            let affected = conn.execute("DELETE FROM users WHERE id = ?1", params![id])?;
            Ok(affected > 0)
        })
        .await
    }

    pub async fn record_audit_log(
        &self,
        username: impl Into<String>,
        action: impl Into<String>,
        target_process: Option<String>,
        details: Option<String>,
    ) -> DbResult<AuditLog> {
        let username = username.into();
        let action = action.into();

        self.execute_blocking(move |conn| {
            let timestamp = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT INTO audit_logs (timestamp, username, action, target_process, details)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![timestamp, username, action, target_process, details],
            )?;

            let id = conn.last_insert_rowid();
            Ok(AuditLog {
                id,
                timestamp,
                username,
                action,
                target_process,
                details,
            })
        })
        .await
    }

    pub async fn list_audit_logs(&self, limit: i64, offset: i64) -> DbResult<Vec<AuditLog>> {
        self.execute_blocking(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, username, action, target_process, details
                 FROM audit_logs
                 ORDER BY id DESC
                 LIMIT ?1 OFFSET ?2",
            )?;

            let rows = stmt
                .query_map(params![limit, offset], |row| {
                    Ok(AuditLog {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        username: row.get(2)?,
                        action: row.get(3)?,
                        target_process: row.get(4)?,
                        details: row.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            Ok(rows)
        })
        .await
    }

    pub async fn list_audit_logs_for_process(
        &self,
        process_name: String,
        limit: i64,
    ) -> DbResult<Vec<AuditLog>> {
        self.execute_blocking(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, timestamp, username, action, target_process, details
                 FROM audit_logs
                 WHERE target_process = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )?;

            let rows = stmt
                .query_map(params![process_name, limit], |row| {
                    Ok(AuditLog {
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        username: row.get(2)?,
                        action: row.get(3)?,
                        target_process: row.get(4)?,
                        details: row.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            Ok(rows)
        })
        .await
    }

    pub async fn prune_audit_logs_older_than(&self, iso_cutoff: String) -> DbResult<usize> {
        self.execute_blocking(move |conn| {
            let deleted = conn.execute(
                "DELETE FROM audit_logs WHERE timestamp < ?1",
                params![iso_cutoff],
            )?;
            Ok(deleted)
        })
        .await
    }
}
