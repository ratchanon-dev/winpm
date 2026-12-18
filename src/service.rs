use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows_service::{
    define_windows_service,
    service::{
        ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
        ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
        ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
    service_manager::{ServiceManager, ServiceManagerAccess},
};

use crate::api::{build_router, AppState};
use crate::db::{Database, DEFAULT_DB_DIR};
use crate::process::ProcessManager;

pub const SERVICE_NAME: &str = "WinPM";
pub const SERVICE_DISPLAY_NAME: &str = "WinPM Centralized Process Manager";
pub const SERVICE_DESCRIPTION: &str =
    "Windows-native centralized process manager with Job Object isolation and embedded Web Dashboard.";

static CONFIGURED_PORT: OnceLock<u16> = OnceLock::new();

struct SingleInstanceGuard(HANDLE);

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl SingleInstanceGuard {
    fn acquire() -> Result<Self> {
        let mut wide: Vec<u16> = "Global\\WinPM_Daemon_Singleton_Mutex"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let handle = match CreateMutexW(None, true, PCWSTR(wide.as_mut_ptr())) {
                Ok(h) => h,
                Err(err) => {
                    if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                        anyhow::bail!(
                            "Another WinPM daemon/service instance is already running on this machine."
                        );
                    }
                    let mut local_wide: Vec<u16> = "Local\\WinPM_Daemon_Singleton_Mutex"
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    CreateMutexW(None, true, PCWSTR(local_wide.as_mut_ptr()))
                        .context("Failed creating WinPM single-instance mutex")?
                }
            };
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(handle);
                anyhow::bail!(
                    "Another WinPM daemon/service instance is already running on this machine."
                );
            }
            Ok(Self(handle))
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

define_windows_service!(ffi_service_main, winpm_service_main);

pub fn install_service(port: u16) -> Result<()> {
    let manager_access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let service_manager = ServiceManager::local_computer(None::<&str>, manager_access)
        .context("Failed to connect to Windows Service Control Manager (run as Administrator)")?;

    if service_manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .is_ok()
    {
        anyhow::bail!(
            "Service '{SERVICE_NAME}' is already installed. Run `winpm uninstall` first to reinstall."
        );
    }

    let exe_path = std::env::current_exe()
        .context("Failed to determine current WinPM executable path")?;

    let launch_args = vec![
        OsString::from("service"),
        OsString::from("--port"),
        OsString::from(port.to_string()),
    ];

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path.clone(),
        launch_arguments: launch_args,
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    let service = service_manager
        .create_service(
            &service_info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .context("Failed to create WinPM Windows Service")?;

    let _ = service.set_description(SERVICE_DESCRIPTION);

    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(15),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
        ]),
    };
    if let Err(err) = service.update_failure_actions(failure_actions) {
        warn!("Could not set SCM failure recovery actions: {err}");
    }

    println!(
        "Installed service '{SERVICE_NAME}' ({})",
        exe_path.display()
    );
    println!("  Account    : LocalSystem (Session 0)");
    println!("  Start Type : Automatic");
    println!("  Web UI     : http://localhost:{port}");

    match service.start::<&OsStr>(&[]) {
        Ok(()) => println!("Service '{SERVICE_NAME}' started successfully."),
        Err(err) => println!(
            "Service installed, but automatic start returned: {err}\nStart manually via `sc.exe start {SERVICE_NAME}` or `Start-Service {SERVICE_NAME}`."
        ),
    }

    Ok(())
}

pub fn uninstall_service() -> Result<()> {
    let manager_access = ServiceManagerAccess::CONNECT;
    let service_manager = ServiceManager::local_computer(None::<&str>, manager_access)
        .context("Failed to connect to Windows Service Control Manager (run as Administrator)")?;

    let service_access =
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let service = service_manager
        .open_service(SERVICE_NAME, service_access)
        .with_context(|| format!("Service '{SERVICE_NAME}' is not installed"))?;

    let status = service
        .query_status()
        .context("Failed querying WinPM service status")?;

    if status.current_state != ServiceState::Stopped {
        println!("Stopping '{SERVICE_NAME}' service...");
        let _ = service.stop();

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(400));
            if let Ok(curr) = service.query_status() {
                if curr.current_state == ServiceState::Stopped {
                    break;
                }
            }
        }
    }

    service
        .delete()
        .context("Failed marking WinPM service for deletion")?;

    println!("Service '{SERVICE_NAME}' stopped and uninstalled successfully.");
    Ok(())
}

pub fn reload_or_start_service_if_installed(start_requested: bool) -> Result<Option<String>> {
    let Ok(service_manager) =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return Ok(None);
    };

    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START;
    let Ok(service) = service_manager.open_service(SERVICE_NAME, access) else {
        return Ok(None);
    };

    let status = service
        .query_status()
        .context("Failed querying WinPM service status")?;

    if !start_requested {
        return Ok(Some(format!(
            "WinPM service is currently {:?} (--no-start specified; processes saved to SQLite for next start).",
            status.current_state
        )));
    }

    if status.current_state != ServiceState::Stopped {
        let _ = service.stop();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(350));
            if let Ok(curr) = service.query_status() {
                if curr.current_state == ServiceState::Stopped {
                    break;
                }
            }
        }
    }

    service
        .start::<&OsStr>(&[])
        .context("Failed starting WinPM Windows Service after migration")?;

    Ok(Some(
        "WinPM Windows Service restarted; migrated processes are now running in Session 0 Job Objects."
            .to_string(),
    ))
}

pub fn dispatch_service(port: u16) -> Result<()> {
    let _ = CONFIGURED_PORT.set(port);
    init_service_file_logging();

    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context(
        "Failed starting Windows Service dispatcher (Note: `winpm service` must only be invoked by Windows SCM; use `winpm run` for interactive console mode)",
    )?;

    Ok(())
}

fn winpm_service_main(_arguments: Vec<OsString>) {
    let port = CONFIGURED_PORT.get().copied().unwrap_or(9876);

    if let Err(err) = execute_service_lifecycle(port) {
        error!("Fatal error in WinPM service execution: {err:#}");
    }
}

fn execute_service_lifecycle(port: u16) -> Result<()> {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let shutdown_tx_cell = std::sync::Mutex::new(Some(shutdown_tx));

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!(
                    "Received SCM {:?} signal; initiating graceful shutdown...",
                    control_event
                );
                if let Ok(mut guard) = shutdown_tx_cell.lock() {
                    if let Some(tx) = guard.take() {
                        let _ = tx.send(());
                    }
                }
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .context("Failed registering SCM service control handler")?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(15),
        process_id: None,
    })?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("winpm-worker")
        .build()
        .context("Failed creating Tokio multi-thread runtime in Session 0")?;

    let run_result = runtime.block_on(async {
        let status_for_ready = status_handle.clone();

        run_server(
            port,
            Some(move || {

                if let Err(err) = status_for_ready.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::Running,
                    controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 0,
                    wait_hint: Duration::default(),
                    process_id: None,
                }) {
                    error!("Failed reporting ServiceState::Running to SCM: {err}");
                }
            }),
            async move {
                let _ = shutdown_rx.await;

                let _ = status_handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::StopPending,
                    controls_accepted: ServiceControlAccept::empty(),
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 1,
                    wait_hint: Duration::from_secs(15),
                    process_id: None,
                });
            },
        )
        .await
    });

    let exit_code = match &run_result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(err) => {
            error!("WinPM server loop exited with error: {err:#}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    run_result
}

pub async fn run_server<F, S>(
    port: u16,
    on_ready: Option<F>,
    shutdown_signal: S,
) -> Result<()>
where
    F: FnOnce(),
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let _singleton_guard = SingleInstanceGuard::acquire()?;

    info!("Initializing WinPM SQLite database...");
    let db = Database::init_default().context("Failed initializing WinPM SQLite database")?;
    info!("Database initialized at {}", db.path().display());

    info!("Initializing ProcessManager and launching auto-start processes...");
    let pm = ProcessManager::init(db.clone())
        .await
        .context("Failed initializing ProcessManager")?;

    let autostart_count = db
        .list_autostart_processes()
        .await
        .map(|v| v.len())
        .unwrap_or(0);
    info!("ProcessManager online ({autostart_count} auto-start processes triggered)");

    let app_state = AppState::new(db.clone(), pm.clone());
    let router = build_router(app_state);

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Failed binding Web Dashboard HTTP server on {bind_addr}"))?;

    info!("WinPM Web Dashboard & API listening on http://{bind_addr}");

    let _ = db
        .record_audit_log(
            "system",
            "SERVICE_START",
            None,
            Some(format!(
                "WinPM started on port {port} ({autostart_count} auto-start processes)"
            )),
        )
        .await;

    if let Some(ready_cb) = on_ready {
        ready_cb();
    }

    let pm_for_shutdown = pm.clone();
    let db_for_shutdown = db.clone();

    let server_res = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal)
        .await;

    info!("HTTP server stopped accepting new connections; terminating managed Job Objects...");
    pm_for_shutdown.shutdown_all().await;

    let _ = db_for_shutdown
        .record_audit_log(
            "system",
            "SERVICE_STOP",
            None,
            Some("WinPM service shut down cleanly and terminated all child Job Objects".to_string()),
        )
        .await;

    server_res.context("Axum HTTP server error")?;
    info!("WinPM shutdown complete.");
    Ok(())
}

fn init_service_file_logging() {
    let _ = std::fs::create_dir_all(DEFAULT_DB_DIR);
    let log_file_path = format!(r"{DEFAULT_DB_DIR}\service.log");

    if let Ok(file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file_path)
    {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("winpm=info,tower_http=info")),
            )
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .try_init();
    }
}
