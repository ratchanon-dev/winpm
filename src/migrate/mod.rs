use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{info, warn};

use crate::db::{
    Database, NewProcessConfig, NewRuntime, Runtime, DESIRED_STATE_RUNNING, DESIRED_STATE_STOPPED,
};
use crate::process::ProcessManager;

/// Well-known Windows OS & PM2 internal environment keys to strip from `dump.pm2`
/// so only genuine user application configuration (`PORT`, `NODE_ENV`, `MONGO_URI`,
/// `DB_URI`, `SECRET_KEY`, `DOTENV_CONFIG_PATH`, `CORS_ORIGIN`, `NODE_OPTIONS`, etc.) is preserved.
const STRIPPED_EXACT_ENV_KEYS: &[&str] = &[
    // PM2 internal keys
    "NODE_APP_INSTANCE",
    "VIZION_RUNNING",
    "WINDOWSHIDE",
    "AUTORESTART",
    "AUTOKILL",
    "EXEC_MODE",
    "INSTANCES",
    "INSTANCE_VAR",
    "MERGE_LOGS",
    "TREEKILL",
    "AUTOMATION",
    "KILL_RETRY_TIME",
    "USERNAME",
    "UNIQUE_ID",
    "STATUS",
    "PM_ID",
    "NAME",
    "NAMESPACE",
    "FILTER_ENV",
    "WATCH",
    "ENV",
    "ARGS",
    "NODE_ARGS",
    "EXEC_INTERPRETER",
    "PM_EXEC_PATH",
    "PM_CWD",
    "PM_OUT_LOG_PATH",
    "PM_ERR_LOG_PATH",
    "PM_PID_PATH",
    "CREATED_AT",
    "PM_UPTIME",
    "UNSTABLE_RESTARTS",
    "RESTART_TIME",
    "VERSION",
    "VERSIONING",
    "VIZION",
    // Standard Windows / shell environment noise dumped by PM2 into process env snapshots
    "ALLUSERSPROFILE",
    "APPDATA",
    "CLIENTNAME",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMPUTERNAME",
    "COMSPEC",
    "DRIVERDATA",
    "FPS_BROWSER_APP_PROFILE_STRING",
    "FPS_BROWSER_USER_PROFILE_STRING",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "ONEDRIVE",
    "ONEDRIVECOMMERCIAL",
    "ONEDRIVECONSUMER",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PROMPT",
    "PSMODULEPATH",
    "PUBLIC",
    "SESSIONNAME",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "USERDNSDOMAIN",
    "USERDOMAIN",
    "USERDOMAIN_ROAMINGPROFILE",
    "USERPROFILE",
    "WINDIR",
    "WT_PROFILE_ID",
    "WT_SESSION",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "COLORTERM",
    "VSCODE_IPC_HOOK_CLI",
    "NVM_HOME",
    "NVM_SYMLINK",
    "CHOCOLATEYINSTALL",
    "CHOCOLATEYLASTPATHUPDATE",
];

// ============================================================================
// Public Types & Payloads
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConflictStrategy {
    Skip,
    Overwrite,
}

impl Default for ConflictStrategy {
    fn default() -> Self {
        Self::Skip
    }
}

impl ConflictStrategy {
    pub fn from_str_flexible(raw: Option<&str>) -> Result<Self> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("skip") => Ok(Self::Skip),
            Some("overwrite") => Ok(Self::Overwrite),
            Some(other) => bail!(
                "Invalid conflict_strategy '{other}' (expected 'skip' or 'overwrite')"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Overwrite => "overwrite",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPm2Home {
    pub pm2_home: String,
    pub dump_path: String,
    pub dump_exists: bool,
    pub app_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPm2App {
    pub pm2_home: String,
    pub dump_path: String,
    pub name: String,
    pub script: String,
    pub args: Vec<String>,
    pub working_dir: String,
    pub raw_interpreter: Option<String>,
    pub resolved_interpreter_exe: Option<String>,
    pub matched_runtime: Option<String>,
    pub will_register_runtime: bool,
    pub node_args: Vec<String>,
    pub env_vars: HashMap<String, String>,
    pub auto_restart: bool,
    pub restart_delay_ms: i64,
    pub max_restarts: i64,
    pub exists_in_winpm: bool,
}

impl DiscoveredPm2App {
    pub fn to_new_process_config(&self, final_interpreter: Option<String>) -> NewProcessConfig {
        NewProcessConfig {
            name: self.name.clone(),
            interpreter: final_interpreter,
            script: self.script.clone(),
            args: self.args.clone(),
            working_dir: self.working_dir.clone(),
            env_vars: self.env_vars.clone(),
            auto_start: true,
            auto_restart: self.auto_restart,
            restart_delay_ms: self.restart_delay_ms,
            max_restarts: self.max_restarts,
            log_timestamps: true,
            log_retention_days: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pm2ScanResponse {
    pub scanned_homes: Vec<DiscoveredPm2Home>,
    pub apps: Vec<DiscoveredPm2App>,
}

#[derive(Debug, Clone)]
pub struct Pm2MigrateParams {
    pub custom_pm2_homes: Vec<String>,
    pub selected_names: Option<Vec<String>>,
    pub conflict_strategy: ConflictStrategy,
    pub start_immediately: bool,
    pub stop_old_pm2: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pm2KillOutcome {
    pub pm2_home: String,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pm2MigrateResponse {
    pub scanned_homes: Vec<DiscoveredPm2Home>,
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub skipped: Vec<String>,
    pub started: Vec<String>,
    pub start_errors: Vec<String>,
    pub registered_runtimes: Vec<Runtime>,
    pub stopped_pm2_homes: Vec<Pm2KillOutcome>,
}

// ============================================================================
// Discovery & Scanning
// ============================================================================

/// Scans standard Windows PM2 homes (`%PM2_HOME%`, `C:\Users\*\.pm2`, `D:\Firmer\.pm2_local`,
/// `D:\Firmer\.pm2_online`, plus `custom_pm2_homes`), parses `dump.pm2`, filters environment
/// variables, merges `node_args` into `NODE_OPTIONS`, and matches interpreters against WinPM `runtimes`.
pub async fn scan_pm2(db: &Database, custom_pm2_homes: &[String]) -> Result<Pm2ScanResponse> {
    let existing_processes = db.list_processes().await?;
    let existing_names: HashSet<String> = existing_processes
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .collect();

    let existing_runtimes = db.list_runtimes().await?;
    let custom_homes = custom_pm2_homes.to_vec();

    let scan_res = tokio::task::spawn_blocking(move || {
        scan_pm2_blocking(&custom_homes, &existing_names, &existing_runtimes)
    })
    .await??;

    Ok(scan_res)
}

fn scan_pm2_blocking(
    custom_homes: &[String],
    existing_process_names: &HashSet<String>,
    existing_runtimes: &[Runtime],
) -> Result<Pm2ScanResponse> {
    let candidate_dirs = collect_candidate_pm2_homes(custom_homes);
    let default_node_on_path = find_executable_in_path("node.exe")
        .or_else(|| find_executable_in_path("node"));

    let mut scanned_homes = Vec::new();
    let mut apps = Vec::new();

    for home_dir in candidate_dirs {
        let home_str = home_dir.to_string_lossy().to_string();
        let dump_path = resolve_dump_file_path(&home_dir);
        let dump_str = dump_path.to_string_lossy().to_string();

        if !dump_path.is_file() {
            // Always report custom homes or existing `.pm2*` directories that lack a dump file
            if home_dir.exists()
                || custom_homes
                    .iter()
                    .any(|c| normalize_win_path_key(Path::new(c)) == normalize_win_path_key(&home_dir))
            {
                scanned_homes.push(DiscoveredPm2Home {
                    pm2_home: home_str,
                    dump_path: dump_str,
                    dump_exists: false,
                    app_count: 0,
                    parse_error: None,
                });
            }
            continue;
        }

        match parse_dump_file(
            &home_str,
            &dump_path,
            existing_process_names,
            existing_runtimes,
            default_node_on_path.as_deref(),
        ) {
            Ok(mut parsed_apps) => {
                let count = parsed_apps.len();
                scanned_homes.push(DiscoveredPm2Home {
                    pm2_home: home_str,
                    dump_path: dump_str,
                    dump_exists: true,
                    app_count: count,
                    parse_error: None,
                });
                apps.append(&mut parsed_apps);
            }
            Err(err) => {
                warn!("Failed parsing PM2 dump '{}': {err}", dump_path.display());
                scanned_homes.push(DiscoveredPm2Home {
                    pm2_home: home_str,
                    dump_path: dump_str,
                    dump_exists: true,
                    app_count: 0,
                    parse_error: Some(err.to_string()),
                });
            }
        }
    }

    Ok(Pm2ScanResponse {
        scanned_homes,
        apps,
    })
}

fn collect_candidate_pm2_homes(custom_homes: &[String]) -> Vec<PathBuf> {
    let mut seen_keys = HashSet::new();
    let mut result = Vec::new();

    let mut push_unique = |p: PathBuf| {
        if p.as_os_str().is_empty() {
            return;
        }
        // If someone passed `...\dump.pm2` directly, normalize to its parent directory
        let dir = if p
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("dump.pm2") || n.eq_ignore_ascii_case("dump.pm2.bak"))
            .unwrap_or(false)
        {
            p.parent().map(Path::to_path_buf).unwrap_or(p)
        } else {
            p
        };

        let key = normalize_win_path_key(&dir);
        if seen_keys.insert(key) {
            result.push(dir);
        }
    };

    // 1. `%PM2_HOME%` environment variable
    if let Ok(env_home) = env::var("PM2_HOME") {
        let trimmed = env_home.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed));
        }
    }

    // 2. `C:\Users\*\.pm2`
    let users_root = Path::new(r"C:\Users");
    if let Ok(entries) = fs::read_dir(users_root) {
        for entry in entries.flatten() {
            let user_dir = entry.path();
            if user_dir.is_dir() {
                let pm2_dir = user_dir.join(".pm2");
                if pm2_dir.exists() {
                    push_unique(pm2_dir);
                }
            }
        }
    }

    // Also check `%USERPROFILE%\.pm2` in case profiles live on a non-C: volume
    if let Ok(profile) = env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            let pm2_dir = PathBuf::from(trimmed).join(".pm2");
            if pm2_dir.exists() {
                push_unique(pm2_dir);
            }
        }
    }

    // 3. `D:\Firmer\.pm2_local` and `D:\Firmer\.pm2_online`
    let firmer_local = PathBuf::from(r"D:\Firmer\.pm2_local");
    if firmer_local.exists() {
        push_unique(firmer_local);
    }
    let firmer_online = PathBuf::from(r"D:\Firmer\.pm2_online");
    if firmer_online.exists() {
        push_unique(firmer_online);
    }

    // 4. Custom PM2 homes supplied via API query/body or CLI `--pm2-home`
    for raw in custom_homes {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed));
        }
    }

    result
}

fn resolve_dump_file_path(pm2_home: &Path) -> PathBuf {
    let primary = pm2_home.join("dump.pm2");
    if primary.is_file() {
        return primary;
    }
    let backup = pm2_home.join("dump.pm2.bak");
    if backup.is_file() {
        return backup;
    }
    primary
}

fn parse_dump_file(
    pm2_home: &str,
    dump_path: &Path,
    existing_process_names: &HashSet<String>,
    existing_runtimes: &[Runtime],
    default_node_on_path: Option<&Path>,
) -> Result<Vec<DiscoveredPm2App>> {
    let raw_bytes = fs::read(dump_path)?;
    // Strip UTF-8 BOM if present
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    let trimmed = raw_text.trim_start_matches('\u{feff}').trim();

    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let root: Value = serde_json::from_str(trimmed)?;
    let entries: Vec<&Value> = match &root {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => {
            if let Some(Value::Array(apps)) = map.get("apps") {
                apps.iter().collect()
            } else {
                vec![&root]
            }
        }
        _ => bail!("Unexpected JSON root in dump.pm2 (expected JSON array)"),
    };

    let dump_str = dump_path.to_string_lossy().to_string();
    let mut discovered = Vec::new();
    // Deduplicate cluster-mode sibling instances inside the same `dump.pm2` that share the same `name`
    let mut seen_names_in_dump = HashSet::new();

    for item in entries {
        let Some(obj) = item.as_object() else {
            continue;
        };

        // PM2 dump entries store fields at top-level and/or nested inside `pm2_env`
        let pm2_env = obj.get("pm2_env").and_then(Value::as_object);

        let script = extract_string_field(obj, pm2_env, &["pm_exec_path", "script"])
            .unwrap_or_default();
        if script.is_empty() {
            continue;
        }

        let name = extract_string_field(obj, pm2_env, &["name"]).unwrap_or_else(|| {
            Path::new(&script)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("pm2-app")
                .to_string()
        });

        if !seen_names_in_dump.insert(name.to_ascii_lowercase()) {
            continue;
        }

        let working_dir = extract_string_field(obj, pm2_env, &["pm_cwd", "cwd"])
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                Path::new(&script)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| r"C:\".to_string())
            });

        let args = extract_string_list(obj, pm2_env, &["args"]);
        let node_args = extract_string_list(obj, pm2_env, &["node_args", "interpreter_args"]);

        let raw_interpreter =
            extract_string_field(obj, pm2_env, &["exec_interpreter", "interpreter"]);

        let (resolved_exe, matched_rt, will_register) = resolve_and_match_interpreter(
            raw_interpreter.as_deref(),
            &script,
            existing_runtimes,
            default_node_on_path,
        );

        let mut env_vars = extract_filtered_env(obj, pm2_env);
        merge_node_args_into_env(&mut env_vars, &node_args);

        let auto_restart = extract_bool_field(obj, pm2_env, &["autorestart"]).unwrap_or(true);
        let restart_delay_ms = extract_i64_field(obj, pm2_env, &["restart_delay"])
            .filter(|d| *d >= 100)
            .unwrap_or(2000);
        let max_restarts = extract_i64_field(obj, pm2_env, &["max_restarts"]).unwrap_or(10);

        let exists_in_winpm = existing_process_names.contains(&name.to_ascii_lowercase());

        discovered.push(DiscoveredPm2App {
            pm2_home: pm2_home.to_string(),
            dump_path: dump_str.clone(),
            name,
            script,
            args,
            working_dir,
            raw_interpreter,
            resolved_interpreter_exe: resolved_exe,
            matched_runtime: matched_rt,
            will_register_runtime: will_register,
            node_args,
            env_vars,
            auto_restart,
            restart_delay_ms,
            max_restarts,
            exists_in_winpm,
        });
    }

    Ok(discovered)
}

// ============================================================================
// Migration Execution (Shared by REST API & CLI `winpm migrate-pm2`)
// ============================================================================

/// Executes the full PM2 -> WinPM migration against `Database` and optional live `ProcessManager`:
/// 1. Discovers apps across standard + custom PM2 homes
/// 2. Auto-registers any new on-disk `.exe` interpreter into `runtimes`
/// 3. Optionally stops old PM2 daemons (`pm2 kill` with `PM2_HOME`) before spawning new processes
///    so migrated ports (`PORT`) do not collide
/// 4. Creates or overwrites WinPM processes (and starts them in Job Objects if `pm` is active and `start_immediately` is true)
/// 5. Records an immutable `PM2_MIGRATE` entry in `audit_logs`.
pub async fn execute_pm2_migration(
    db: &Database,
    pm: Option<&ProcessManager>,
    actor_username: &str,
    params: Pm2MigrateParams,
) -> Result<Pm2MigrateResponse> {
    let scan = scan_pm2(db, &params.custom_pm2_homes).await?;

    let selected_filter: Option<HashSet<String>> = params.selected_names.as_ref().map(|names| {
        names
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .filter(|n| !n.is_empty())
            .collect()
    });

    let target_apps: Vec<DiscoveredPm2App> = scan
        .apps
        .into_iter()
        .filter(|app| match &selected_filter {
            Some(set) => set.contains(&app.name.to_ascii_lowercase()),
            None => true,
        })
        .collect();

    // Determine which PM2 homes contain apps that will actually be migrated
    let mut homes_to_kill: Vec<String> = Vec::new();
    let mut seen_kill_homes: HashSet<String> = HashSet::new();

    for app in &target_apps {
        let will_apply = !app.exists_in_winpm || params.conflict_strategy == ConflictStrategy::Overwrite;
        if will_apply {
            let key = normalize_win_path_key(Path::new(&app.pm2_home));
            if seen_kill_homes.insert(key) {
                homes_to_kill.push(app.pm2_home.clone());
            }
        }
    }

    // If `stop_old_pm2` is requested and no specific apps matched (or all homes with dumps should be stopped
    // when custom homes were passed), also include scanned homes that had a valid dump and selected apps
    if params.stop_old_pm2 && homes_to_kill.is_empty() && selected_filter.is_none() {
        for h in &scan.scanned_homes {
            if h.dump_exists && h.app_count > 0 {
                let key = normalize_win_path_key(Path::new(&h.pm2_home));
                if seen_kill_homes.insert(key) {
                    homes_to_kill.push(h.pm2_home.clone());
                }
            }
        }
    }

    // Stop old PM2 daemons BEFORE starting new WinPM Job Objects so bound TCP ports are released cleanly
    let mut stopped_pm2_homes = Vec::new();
    if params.stop_old_pm2 {
        for home in homes_to_kill {
            let home_clone = home.clone();
            let outcome = tokio::task::spawn_blocking(move || run_pm2_kill(&home_clone)).await?;
            stopped_pm2_homes.push(outcome);
        }
    }

    let mut runtimes = db.list_runtimes().await?;
    let mut registered_runtimes = Vec::new();

    let mut created = Vec::new();
    let mut updated = Vec::new();
    let mut skipped = Vec::new();
    let mut started = Vec::new();
    let mut start_errors = Vec::new();
    let mut seen_migrated_names = HashSet::new();

    for app in target_apps {
        let name_key = app.name.to_ascii_lowercase();
        if !seen_migrated_names.insert(name_key) {
            // If the same process name appears across two different PM2 homes, apply conflict strategy
            if params.conflict_strategy == ConflictStrategy::Skip {
                skipped.push(app.name.clone());
                continue;
            }
        }

        let existing_proc = db.get_process_by_name(app.name.clone()).await?;
        if existing_proc.is_some() && params.conflict_strategy == ConflictStrategy::Skip {
            skipped.push(app.name.clone());
            continue;
        }

        // Resolve or auto-register runtime interpreter in `runtimes`
        let final_interpreter = ensure_runtime_registered(db, &mut runtimes, &mut registered_runtimes, &app).await;

        let mut new_cfg = app.to_new_process_config(final_interpreter);
        // Keep `auto_start = true` for Session 0 boot persistence
        new_cfg.auto_start = true;

        if let Some(existing) = existing_proc {
            // Overwrite strategy
            if let Some(pm_ref) = pm {
                pm_ref.update_process(existing.id, new_cfg).await?;
                if params.start_immediately {
                    match pm_ref.start_process(existing.id).await {
                        Ok(_) => started.push(app.name.clone()),
                        Err(err) => start_errors.push(format!("{}: {err}", app.name)),
                    }
                } else {
                    let _ = pm_ref.stop_process(existing.id).await;
                }
            } else {
                db.update_process(existing.id, new_cfg).await?;
                let target_desired = if params.start_immediately {
                    DESIRED_STATE_RUNNING
                } else {
                    DESIRED_STATE_STOPPED
                };
                db.update_process_desired_state(existing.id, target_desired)
                    .await?;
            }
            updated.push(app.name);
        } else {
            // New process
            if let Some(pm_ref) = pm {
                // Create in DB first so we control immediate spawn explicitly according to `start_immediately`
                if params.start_immediately {
                    match pm_ref.create_process(new_cfg, true).await {
                        Ok(_) => {
                            created.push(app.name.clone());
                            started.push(app.name);
                        }
                        Err(err) => {
                            start_errors.push(format!("{}: {err}", app.name));
                        }
                    }
                } else {
                    // Persist with `auto_start = true` for future boots without spawning immediately when `start_immediately == false`
                    let mut deferred_cfg = new_cfg.clone();
                    deferred_cfg.auto_start = false;
                    let snap = pm_ref.create_process(deferred_cfg, false).await?;
                    // Restore `auto_start = true` in DB & memory without starting right now
                    let _ = pm_ref.update_process(snap.id, new_cfg).await;
                    created.push(app.name);
                }
            } else {
                let desired = if params.start_immediately {
                    DESIRED_STATE_RUNNING
                } else {
                    DESIRED_STATE_STOPPED
                };
                db.create_process_with_desired_state(new_cfg, desired).await?;
                created.push(app.name);
            }
        }
    }

    let details = format!(
        "PM2 migration (strategy={}, start_immediately={}, stop_old_pm2={}): created={}, updated={}, skipped={}, started={}, runtimes_added={}, pm2_homes_stopped={}",
        params.conflict_strategy.as_str(),
        params.start_immediately,
        params.stop_old_pm2,
        created.len(),
        updated.len(),
        skipped.len(),
        started.len(),
        registered_runtimes.len(),
        stopped_pm2_homes.iter().filter(|k| k.success).count()
    );

    let _ = db
        .record_audit_log(actor_username, "PM2_MIGRATE", None, Some(details.clone()))
        .await;

    info!("{details}");

    Ok(Pm2MigrateResponse {
        scanned_homes: scan.scanned_homes,
        created,
        updated,
        skipped,
        started,
        start_errors,
        registered_runtimes,
        stopped_pm2_homes,
    })
}

async fn ensure_runtime_registered(
    db: &Database,
    runtimes: &mut Vec<Runtime>,
    registered_runtimes: &mut Vec<Runtime>,
    app: &DiscoveredPm2App,
) -> Option<String> {
    if let Some(ref matched_name) = app.matched_runtime {
        return Some(matched_name.clone());
    }

    if let Some(ref exe_str) = app.resolved_interpreter_exe {
        let exe_path = Path::new(exe_str);
        // Check again against `runtimes` in case a prior app in the same batch just registered it
        let target_key = normalize_win_path_key(exe_path);
        if let Some(existing) = runtimes
            .iter()
            .find(|r| normalize_win_path_key(Path::new(&r.path)) == target_key)
        {
            return Some(existing.name.clone());
        }

        if exe_path.is_file()
            && exe_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
        {
            let base_alias = derive_runtime_alias(exe_path);
            let existing_names: HashSet<String> = runtimes
                .iter()
                .map(|r| r.name.to_ascii_lowercase())
                .collect();

            let mut candidate = base_alias.clone();
            let mut suffix = 2;
            while existing_names.contains(&candidate.to_ascii_lowercase()) {
                candidate = format!("{base_alias}-{suffix}");
                suffix += 1;
            }

            match db
                .create_runtime(NewRuntime {
                    name: candidate.clone(),
                    path: exe_str.clone(),
                })
                .await
            {
                Ok(created_rt) => {
                    info!(
                        "Auto-registered runtime '{}' -> '{}'",
                        created_rt.name, created_rt.path
                    );
                    let alias = created_rt.name.clone();
                    runtimes.push(created_rt.clone());
                    registered_runtimes.push(created_rt);
                    return Some(alias);
                }
                Err(err) => {
                    warn!(
                        "Could not auto-register runtime '{}' ({}): {err}",
                        candidate, exe_str
                    );
                    return Some(exe_str.clone());
                }
            }
        }

        return Some(exe_str.clone());
    }

    app.raw_interpreter
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(String::from)
}

// ============================================================================
// Field Mapping, Env Filtering, `node_args` & Interpreter Helpers
// ============================================================================

fn extract_string_field(
    top: &serde_json::Map<String, Value>,
    pm2_env: Option<&serde_json::Map<String, Value>>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(val) = pm2_env.and_then(|m| m.get(*key)).or_else(|| top.get(*key)) {
            if let Some(s) = val.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn extract_bool_field(
    top: &serde_json::Map<String, Value>,
    pm2_env: Option<&serde_json::Map<String, Value>>,
    keys: &[&str],
) -> Option<bool> {
    for key in keys {
        if let Some(val) = pm2_env.and_then(|m| m.get(*key)).or_else(|| top.get(*key)) {
            if let Some(b) = val.as_bool() {
                return Some(b);
            }
        }
    }
    None
}

fn extract_i64_field(
    top: &serde_json::Map<String, Value>,
    pm2_env: Option<&serde_json::Map<String, Value>>,
    keys: &[&str],
) -> Option<i64> {
    for key in keys {
        if let Some(val) = pm2_env.and_then(|m| m.get(*key)).or_else(|| top.get(*key)) {
            if let Some(n) = val.as_i64() {
                return Some(n);
            }
            if let Some(s) = val.as_str().and_then(|raw| raw.trim().parse::<i64>().ok()) {
                return Some(s);
            }
        }
    }
    None
}

fn extract_string_list(
    top: &serde_json::Map<String, Value>,
    pm2_env: Option<&serde_json::Map<String, Value>>,
    keys: &[&str],
) -> Vec<String> {
    for key in keys {
        let Some(val) = pm2_env.and_then(|m| m.get(*key)).or_else(|| top.get(*key)) else {
            continue;
        };

        match val {
            Value::Array(items) => {
                let list: Vec<String> = items
                    .iter()
                    .filter_map(|v| match v {
                        Value::String(s) => {
                            let t = s.trim();
                            (!t.is_empty()).then(|| t.to_string())
                        }
                        Value::Number(n) => Some(n.to_string()),
                        Value::Bool(b) => Some(b.to_string()),
                        _ => None,
                    })
                    .collect();
                if !list.is_empty() {
                    return list;
                }
            }
            Value::String(raw) => {
                let tokens = split_cli_tokens(raw);
                if !tokens.is_empty() {
                    return tokens;
                }
            }
            _ => {}
        }
    }
    Vec::new()
}

/// Extracts user environment variables from `pm2_env.env` (and top-level `pm2_env` scalar user vars)
/// while stripping PM2 internal metadata (`PM2_*`, `NODE_APP_INSTANCE`, `vizion_running`, `axm_*`,
/// `windowsHide`, `autorestart`, `exec_mode`, etc.) and Windows host OS snapshot noise.
fn extract_filtered_env(
    top: &serde_json::Map<String, Value>,
    pm2_env: Option<&serde_json::Map<String, Value>>,
) -> HashMap<String, String> {
    let mut cleaned = HashMap::new();

    // Layer 1: `pm2_env` top-level scalar env keys (PM2 flattens active env onto `pm2_env`)
    if let Some(pe) = pm2_env {
        collect_clean_env_entries(pe, &mut cleaned);
    }

    // Layer 2: Explicit `env` object inside `pm2_env.env` or `top.env` (takes precedence)
    if let Some(env_obj) = top.get("env").and_then(Value::as_object) {
        collect_clean_env_entries(env_obj, &mut cleaned);
    }
    if let Some(env_obj) = pm2_env
        .and_then(|m| m.get("env"))
        .and_then(Value::as_object)
    {
        collect_clean_env_entries(env_obj, &mut cleaned);
    }

    cleaned
}

fn collect_clean_env_entries(
    source: &serde_json::Map<String, Value>,
    target: &mut HashMap<String, String>,
) {
    for (key, val) in source {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() || should_strip_env_key(trimmed_key) {
            continue;
        }

        // Only keep scalar values (skip nested PM2 objects/arrays like `axm_monitor`, `env_production`, `_pm2_*`)
        let scalar_str = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null | Value::Array(_) | Value::Object(_) => continue,
        };

        target.insert(trimmed_key.to_string(), scalar_str);
    }
}

fn should_strip_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();

    // Strip PM2 / Keymetrics / internal prefixes & special Windows drive pseudo-vars (`=C:`, `=ExitCode`)
    if upper.starts_with("PM2_")
        || upper.starts_with("PM_")
        || upper.starts_with("AXM_")
        || upper.starts_with("KM_")
        || upper.starts_with("_PM2")
        || upper.starts_with("ENV_")
        || upper.starts_with('=')
        || key.starts_with('_')
    {
        return true;
    }

    if STRIPPED_EXACT_ENV_KEYS.contains(&upper.as_str()) {
        return true;
    }

    // In `pm2_env` flattened objects, lowercase keys with underscores/camelCase (other than user uppercase vars)
    // are PM2 internal runtime fields (e.g. `kill_timeout`, `listen_timeout`, `min_uptime`, `prev_restart_delay`).
    if key.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit()) {
        return true;
    }

    false
}

/// Merges PM2 `node_args` (e.g. `["-r", "D:/Firmer/online_socket_shim.js"]` or
/// `["-r D:/Firmer/online_socket_shim.js"]`) into `NODE_OPTIONS` inside `env_vars` without duplicating flags.
pub fn merge_node_args_into_env(env_vars: &mut HashMap<String, String>, node_args: &[String]) {
    if node_args.is_empty() {
        return;
    }

    let formatted_addition = node_args
        .iter()
        .flat_map(|item| split_cli_tokens(item))
        .map(|tok| {
            if tok.contains(' ') && !tok.starts_with('"') {
                format!("\"{tok}\"")
            } else {
                tok
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    if formatted_addition.is_empty() {
        return;
    }

    // Find any existing `NODE_OPTIONS` key case-insensitively
    let existing_key = env_vars
        .keys()
        .find(|k| k.eq_ignore_ascii_case("NODE_OPTIONS"))
        .cloned()
        .unwrap_or_else(|| "NODE_OPTIONS".to_string());

    let merged_val = match env_vars.get(&existing_key) {
        Some(curr) if !curr.trim().is_empty() => {
            if curr.contains(&formatted_addition) {
                curr.trim().to_string()
            } else {
                format!("{} {}", curr.trim(), formatted_addition)
            }
        }
        _ => formatted_addition,
    };

    env_vars.insert(existing_key, merged_val);
}

fn resolve_and_match_interpreter(
    raw_interpreter: Option<&str>,
    script: &str,
    existing_runtimes: &[Runtime],
    default_node_on_path: Option<&Path>,
) -> (Option<String>, Option<String>, bool) {
    let interp_trimmed = raw_interpreter.map(str::trim).unwrap_or("");

    // Direct executable / `none` interpreter
    if interp_trimmed.eq_ignore_ascii_case("none") {
        return (None, None, false);
    }

    let script_lower = script.to_ascii_lowercase();
    let looks_like_js = script_lower.ends_with(".js")
        || script_lower.ends_with(".cjs")
        || script_lower.ends_with(".mjs")
        || script_lower.ends_with(".ts");

    // 1. Determine candidate interpreter path or alias
    let candidate_exe: Option<PathBuf> = if interp_trimmed.is_empty() {
        if looks_like_js {
            default_node_on_path.map(Path::to_path_buf)
        } else {
            None
        }
    } else if interp_trimmed.eq_ignore_ascii_case("node")
        || interp_trimmed.eq_ignore_ascii_case("node.exe")
    {
        default_node_on_path.map(Path::to_path_buf)
    } else {
        // Check if `raw_interpreter` directly matches a registered WinPM runtime name
        if let Some(rt) = existing_runtimes
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(interp_trimmed))
        {
            return (Some(rt.path.clone()), Some(rt.name.clone()), false);
        }

        let as_path = PathBuf::from(interp_trimmed);
        if as_path.is_file() {
            Some(as_path)
        } else if as_path.extension().is_none() && as_path.with_extension("exe").is_file() {
            Some(as_path.with_extension("exe"))
        } else {
            find_executable_in_path(interp_trimmed)
        }
    };

    let Some(exe_path) = candidate_exe else {
        // Return None for direct `.exe`/`.bat`/`.cmd` scripts when no interpreter was specified
        return (None, None, false);
    };

    let resolved_exe_str = exe_path.to_string_lossy().to_string();
    let exe_key = normalize_win_path_key(&exe_path);

    // 2. Match against existing WinPM `runtimes` by normalized executable path
    if let Some(matched) = existing_runtimes
        .iter()
        .find(|r| normalize_win_path_key(Path::new(&r.path)) == exe_key)
    {
        return (Some(resolved_exe_str), Some(matched.name.clone()), false);
    }

    // 3. If not registered yet and `.exe` exists on disk, flag for auto-registration
    let is_exe_on_disk = exe_path.is_file()
        && exe_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);

    (Some(resolved_exe_str), None, is_exe_on_disk)
}

fn derive_runtime_alias(exe_path: &Path) -> String {
    let stem = exe_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("runtime")
        .to_ascii_lowercase();

    // Try reading `node --version` if this is a `node.exe` binary, or fall back to parent folder version
    if stem == "node" {
        if let Some(parent_name) = exe_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
        {
            let trimmed_ver = parent_name.trim_start_matches(['v', 'V']);
            if trimmed_ver
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                return format!("node-{trimmed_ver}");
            }
        }

        if let Some(ver) = probe_node_version(exe_path) {
            return format!("node-{ver}");
        }

        return "node-system".to_string();
    }

    if let Some(parent_name) = exe_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        let clean_parent: String = parent_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
            .collect();
        if !clean_parent.is_empty() && !clean_parent.eq_ignore_ascii_case(&stem) {
            return format!("{stem}-{}", clean_parent.to_ascii_lowercase());
        }
    }

    stem
}

fn probe_node_version(node_exe: &Path) -> Option<String> {
    let output = Command::new(node_exe)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let cleaned = text.trim().trim_start_matches(['v', 'V']);
    if cleaned
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(false)
    {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn find_executable_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let has_ext = Path::new(binary_name).extension().is_some();

    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if has_ext {
            let candidate = dir.join(binary_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        } else {
            let exe_candidate = dir.join(format!("{binary_name}.exe"));
            if exe_candidate.is_file() {
                return Some(exe_candidate);
            }
            let cmd_candidate = dir.join(format!("{binary_name}.cmd"));
            if cmd_candidate.is_file() {
                return Some(cmd_candidate);
            }
        }
    }
    None
}

fn run_pm2_kill(pm2_home: &str) -> Pm2KillOutcome {
    let pm2_bin = find_executable_in_path("pm2.cmd")
        .or_else(|| find_executable_in_path("pm2.exe"))
        .or_else(|| find_executable_in_path("pm2"));

    let mut cmd = match pm2_bin {
        Some(ref bin_path) => {
            let is_batch = bin_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
                .unwrap_or(false);
            if is_batch {
                let mut c = Command::new("cmd.exe");
                c.arg("/C").arg(bin_path).arg("kill");
                c
            } else {
                let mut c = Command::new(bin_path);
                c.arg("kill");
                c
            }
        }
        None => {
            let mut c = Command::new("cmd.exe");
            c.args(["/C", "pm2", "kill"]);
            c
        }
    };

    cmd.env("PM2_HOME", pm2_home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let combined = match (stdout.is_empty(), stderr.is_empty()) {
                (false, false) => format!("{stdout} | {stderr}"),
                (false, true) => stdout,
                (true, false) => stderr,
                (true, true) => format!("Exited with status {}", out.status),
            };

            Pm2KillOutcome {
                pm2_home: pm2_home.to_string(),
                success: out.status.success(),
                message: combined,
            }
        }
        Err(err) => Pm2KillOutcome {
            pm2_home: pm2_home.to_string(),
            success: false,
            message: format!("Failed invoking `pm2 kill`: {err}"),
        },
    }
}

fn normalize_win_path_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy().replace('/', "\\");
    raw.trim_start_matches(r"\\?\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn split_cli_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes: Option<char> = None;

    for ch in raw.chars() {
        match in_quotes {
            Some(q) if ch == q => {
                in_quotes = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                in_quotes = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => {
                current.push(ch);
            }
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }

    tokens
}
