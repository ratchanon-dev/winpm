# WinPM — Windows Centralized Process Manager

**WinPM** is a Windows-native centralized process manager built in Rust. It runs natively as a **Session 0 Windows Service (`LocalSystem`)**, isolates every managed process tree inside a **Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)**, rotates logs daily with configurable retention, and embeds a single-binary **Web Dashboard & REST/WebSocket API**.

## Features

- **Session 0 Windows Service + CLI:** Install, start, stop, and uninstall via `winpm install`, `winpm uninstall`, or run interactively via `winpm run`.
- **Windows Job Object Isolation:** Guarantees deterministic teardown of child processes and sub-processes on stop, restart, or service shutdown.
- **Daily Log Rotation & Live Streaming:** Automatically writes `<process-name>-YYYY-MM-DD.log` files under `C:\ProgramData\WinPM\logs\`, streams live stdout/stderr over WebSockets across midnight rollovers, and enforces per-process or global log retention policies (1–365 days).
- **NVM & Multi-Runtime Management:** Auto-scans Windows NVM installations (`C:\Users\*\AppData\Local\nvm`, `C:\nvm4w\nodejs`) and supports custom Node.js, Python, Deno, Bun, or native executables.
- **One-Click PM2 Auto-Migration (`GET /api/migrate/pm2/scan`, `POST /api/migrate/pm2`, `winpm migrate-pm2`):**
  - Auto-discovers PM2 homes (`%PM2_HOME%`, `C:\Users\*\.pm2`, `D:\Firmer\.pm2_local`, `D:\Firmer\.pm2_online`, and custom directories).
  - Parses `dump.pm2`, strips internal PM2/Windows environment noise while preserving application variables, merges `node_args` into `NODE_OPTIONS`, and auto-registers discovered `.exe` runtimes.
  - Supports unattended CLI migration (`winpm migrate-pm2 --pm2-home <PATH> --stop-old --no-start --overwrite`).
- **Role-Based Access Control (RBAC) & Audit Trail:** JWT authentication with `Admin`, `Operator`, and `Viewer` roles backed by SQLite (`C:\ProgramData\WinPM\winpm.db`).

## Quick Start

```powershell
# Build release binary
cargo build --release

# Run interactively on http://localhost:9876 (default login: admin / admin123)
.\target\release\winpm.exe run --port 9876

# Install and start as a Session 0 Windows Service (requires Administrator)
.\target\release\winpm.exe install --port 9876

# Migrate existing PM2 processes unattended
.\target\release\winpm.exe migrate-pm2 --stop-old
```
