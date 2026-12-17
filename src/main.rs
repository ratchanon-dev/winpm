mod api;
mod auth;
mod db;
mod migrate;
mod process;
mod service;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::{Parser, Subcommand};
use jsonwebtoken::{encode, EncodingKey, Header};
use tracing::info;

use crate::api::Claims;
use crate::db::{Database, Role};
use crate::migrate::{
    execute_pm2_migration, ConflictStrategy, Pm2MigrateParams, Pm2MigrateResponse,
};

pub const DEFAULT_PORT: u16 = 9876;
const JWT_SECRET_PATH: &str = r"C:\ProgramData\WinPM\jwt.secret";

#[derive(Debug, Parser)]
#[command(
    name = "winpm",
    version,
    about = "WinPM — Windows-native centralized process manager (Session 0 Service + Embedded Web Dashboard)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Register and start WinPM as an Auto-Start Windows Service (LocalSystem / Session 0)
    Install {
        /// TCP port for the embedded Web Dashboard & REST/WS API
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },

    /// Stop and remove the WinPM Windows Service
    Uninstall,

    /// Run WinPM directly in the foreground console for interactive testing
    Run {
        /// TCP port for the embedded Web Dashboard & REST/WS API
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },

    /// Internal entry point invoked by the Windows Service Control Manager (SCM)
    Service {
        /// TCP port for the embedded Web Dashboard & REST/WS API
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },

    /// Auto-discover Windows PM2 dump.pm2 configurations and migrate them into WinPM
    MigratePm2 {
        /// Additional custom PM2_HOME directory path(s) to scan (repeatable)
        #[arg(long = "pm2-home")]
        pm2_homes: Vec<String>,

        /// Execute `pm2 kill` for each migrated PM2_HOME folder to stop old PM2 daemons
        #[arg(long = "stop-old")]
        stop_old: bool,

        /// Do not start migrated processes immediately (persist in WinPM SQLite only)
        #[arg(long = "no-start")]
        no_start: bool,

        /// Overwrite existing WinPM processes when a name conflict occurs (default: skip)
        #[arg(long)]
        overwrite: bool,

        /// Local WinPM API port to notify if a live WinPM server/service is already running
        #[arg(short, long, default_value_t = DEFAULT_PORT)]
        port: u16,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Install { port } => {
            init_console_logging();
            service::install_service(port)?;
        }

        Commands::Uninstall => {
            init_console_logging();
            service::uninstall_service()?;
        }

        Commands::Run { port } => {
            init_console_logging();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("winpm-console")
                .build()?;

            runtime.block_on(async move {
                info!("Starting WinPM in interactive foreground mode on port {port}...");
                info!("Press Ctrl+C to stop all managed child processes and exit.");

                service::run_server(
                    port,
                    Some(|| {
                        println!("------------------------------------------------------------");
                        println!(" WinPM Dashboard Ready : http://localhost:{port}");
                        println!(" Default Login         : admin / admin123");
                        println!("------------------------------------------------------------");
                    }),
                    async {
                        if let Err(err) = tokio::signal::ctrl_c().await {
                            tracing::error!("Failed listening for Ctrl+C signal: {err}");
                        }
                        info!("Ctrl+C received; stopping WinPM...");
                    },
                )
                .await
            })?;
        }

        Commands::Service { port } => {
            // Note: service::dispatch_service configures non-ANSI file logging
            // to `C:\ProgramData\WinPM\service.log` for Session 0 diagnostics.
            service::dispatch_service(port)?;
        }

        Commands::MigratePm2 {
            pm2_homes,
            stop_old,
            no_start,
            overwrite,
            port,
        } => {
            init_console_logging();
            run_cli_pm2_migration(pm2_homes, stop_old, !no_start, overwrite, port)?;
        }
    }

    Ok(())
}

fn run_cli_pm2_migration(
    pm2_homes: Vec<String>,
    stop_old_pm2: bool,
    start_immediately: bool,
    overwrite: bool,
    port: u16,
) -> Result<()> {
    let strategy = if overwrite {
        ConflictStrategy::Overwrite
    } else {
        ConflictStrategy::Skip
    };

    println!("============================================================");
    println!(" WinPM — One-Click PM2 Auto-Migration");
    println!("============================================================");

    // 1. If a live WinPM server/service is already listening on `localhost:{port}` and we can mint
    //    a local Admin JWT from `C:\ProgramData\WinPM\jwt.secret`, execute directly via `POST /api/migrate/pm2`
    //    so the live `ProcessManager` spawns Job Objects immediately in-memory without restarting existing apps.
    if let Some(live_resp) = try_migrate_via_running_api(
        port,
        &pm2_homes,
        strategy,
        start_immediately,
        stop_old_pm2,
    ) {
        print_migration_summary(&live_resp, Some("Executed via running WinPM API server (live Job Objects)"));
        return Ok(());
    }

    // 2. Offline / unattended SQLite migration (when WinPM service is not yet started or port differs)
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("winpm-migrate")
        .build()?;

    let resp = runtime.block_on(async move {
        let db = Database::init_default()
            .context("Failed opening WinPM SQLite database at C:\\ProgramData\\WinPM\\winpm.db")?;

        let params = Pm2MigrateParams {
            custom_pm2_homes: pm2_homes,
            selected_names: None,
            conflict_strategy: strategy,
            start_immediately,
            stop_old_pm2,
        };

        execute_pm2_migration(&db, None, "cli", params).await
    })?;

    // If the WinPM Windows Service is installed, start/reload it when `start_immediately` is true
    let service_note = match service::reload_or_start_service_if_installed(start_immediately) {
        Ok(Some(msg)) => Some(msg),
        Ok(None) => {
            if start_immediately && (!resp.created.is_empty() || !resp.updated.is_empty()) {
                Some(
                    "Processes saved to SQLite (auto_start=true). Run `winpm install` or `winpm run` to launch WinPM."
                        .to_string(),
                )
            } else {
                None
            }
        }
        Err(err) => Some(format!("WinPM service start notice: {err}")),
    };

    print_migration_summary(&resp, service_note.as_deref());
    Ok(())
}

/// Attempts to invoke `POST http://127.0.0.1:{port}/api/migrate/pm2` using a locally signed short-lived
/// Admin JWT if WinPM is currently listening on `port`. Returns `None` if WinPM is not running or unreachable.
fn try_migrate_via_running_api(
    port: u16,
    custom_pm2_homes: &[String],
    strategy: ConflictStrategy,
    start_immediately: bool,
    stop_old_pm2: bool,
) -> Option<Pm2MigrateResponse> {
    let secret = std::env::var("WINPM_JWT_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.into_bytes())
        .or_else(|| std::fs::read(JWT_SECRET_PATH).ok().filter(|b| b.len() >= 32))?;

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let now = Utc::now().timestamp() as usize;
    let claims = Claims {
        sub: "cli-admin".to_string(),
        uid: 1,
        role: Role::Admin,
        iat: now,
        exp: now + 300,
    };

    let token = encode(&Header::default(), &claims, &EncodingKey::from_secret(&secret)).ok()?;

    let body_json = serde_json::json!({
        "custom_pm2_homes": custom_pm2_homes,
        "selected_names": serde_json::Value::Null,
        "conflict_strategy": strategy.as_str(),
        "start_immediately": start_immediately,
        "stop_old_pm2": stop_old_pm2,
    })
    .to_string();

    let request = format!(
        "POST /api/migrate/pm2 HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body_json}",
        body_json.len()
    );

    stream.write_all(request.as_bytes()).ok()?;
    stream.flush().ok()?;

    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).ok()?;

    let (headers_part, body_part) = raw_resp.split_once("\r\n\r\n")?;
    let status_line = headers_part.lines().next()?;
    if !status_line.contains(" 200 ") {
        return None;
    }

    // Handle standard Content-Length or chunked transfer encoding cleanly
    let is_chunked = headers_part
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding: chunked"));

    let clean_body = if is_chunked {
        decode_chunked_http_body(body_part)
    } else {
        body_part.trim().to_string()
    };

    serde_json::from_str::<Pm2MigrateResponse>(&clean_body).ok()
}

fn decode_chunked_http_body(raw: &str) -> String {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        let Some(rel_end) = raw[pos..].find("\r\n") else {
            break;
        };
        let size_hex = raw[pos..pos + rel_end].trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 || pos + chunk_len > bytes.len() {
            break;
        }
        out.extend_from_slice(&bytes[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn print_migration_summary(resp: &Pm2MigrateResponse, mode_note: Option<&str>) {
    println!("Scanned PM2 Homes ({}):", resp.scanned_homes.len());
    if resp.scanned_homes.is_empty() {
        println!("  (none discovered)");
    } else {
        for h in &resp.scanned_homes {
            if let Some(ref err) = h.parse_error {
                println!("  - {} [ERROR: {}]", h.pm2_home, err);
            } else if h.dump_exists {
                println!("  - {} ({} app(s) in dump.pm2)", h.pm2_home, h.app_count);
            } else {
                println!("  - {} (no dump.pm2 found)", h.pm2_home);
            }
        }
    }

    if !resp.registered_runtimes.is_empty() {
        println!(
            "\nAuto-Registered Runtimes ({}):",
            resp.registered_runtimes.len()
        );
        for rt in &resp.registered_runtimes {
            println!("  + {} -> {}", rt.name, rt.path);
        }
    }

    println!("\nMigration Summary:");
    println!(
        "  Created ({}) : {}",
        resp.created.len(),
        if resp.created.is_empty() {
            "—".to_string()
        } else {
            resp.created.join(", ")
        }
    );
    println!(
        "  Updated ({}) : {}",
        resp.updated.len(),
        if resp.updated.is_empty() {
            "—".to_string()
        } else {
            resp.updated.join(", ")
        }
    );
    println!(
        "  Skipped ({}) : {}",
        resp.skipped.len(),
        if resp.skipped.is_empty() {
            "—".to_string()
        } else {
            resp.skipped.join(", ")
        }
    );
    if !resp.started.is_empty() {
        println!(
            "  Started ({}) : {}",
            resp.started.len(),
            resp.started.join(", ")
        );
    }
    for err in &resp.start_errors {
        println!("  [Start Error] {err}");
    }

    if !resp.stopped_pm2_homes.is_empty() {
        println!("\nStopped Old PM2 Daemons (`pm2 kill`):");
        for outcome in &resp.stopped_pm2_homes {
            let tag = if outcome.success { "OK" } else { "WARN" };
            println!("  [{tag}] {} -> {}", outcome.pm2_home, outcome.message);
        }
    }

    if let Some(note) = mode_note {
        println!("\nNote: {note}");
    }
    println!("============================================================");
}

fn init_console_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("winpm=info,tower_http=warn")),
        )
        .with_target(false)
        .try_init();
}
