mod api;
mod db;
mod process;
mod service;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing::info;

pub const DEFAULT_PORT: u16 = 9876;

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
    }

    Ok(())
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
