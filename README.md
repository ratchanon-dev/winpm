# WinPM — Windows Centralized Process Manager

[![Rust](https://img.shields.io/badge/Rust-2021%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Server-0078D6?logo=windows)](https://learn.microsoft.com/en-us/windows/)
[![Architecture](https://img.shields.io/badge/Service-Session%200%20%7C%20Job%20Objects-indigo)]()
[![UI](https://img.shields.io/badge/Dashboard-Embedded%20Web%20UI-10B981)]()

**WinPM** is a single-binary, Windows-native centralized process manager (designed as a modern, zero-dependency alternative to PM2 on Windows). Written in Rust, it runs natively as a **Windows Service in Session 0** under `LocalSystem`, isolates every managed application inside a dedicated **Windows Job Object**, and serves an **embedded Web Dashboard** (`rust-embed`) for multi-user team operations, live log streaming, runtime/NVM management, and audit compliance.

---

## 1. Project Overview & Key Features

Unlike user-session process managers that terminate when a developer logs off RDP or switch contexts across Windows accounts, WinPM is built specifically around Windows kernel and Service Control Manager (SCM) primitives:

- **Centralized Windows Service (Session 0):** Runs headless in the background at OS boot (`AutoStart`) under `NT AUTHORITY\LocalSystem`, ensuring business services remain online regardless of interactive user logons or logoffs.
- **Windows Job Object Tree Containment:** Every spawned process is bound to an anonymous Win32 `JobObject` configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Stopping, restarting, or uninstalling guarantees atomic termination of the entire child process hierarchy (including nested `cmd.exe`, `npm.cmd`, `node.exe`, or Python worker sub-processes) with zero orphaned processes.
- **Multi-Runtime & Cross-Profile NVM Auto-Scanner:** Register multiple Node.js, Python, Deno, Bun, or custom executables. Includes a built-in NVM scanner (`POST /api/runtimes/scan-nvm`) that discovers `node.exe` versions across `C:\Users\*\AppData\Local\nvm`, `C:\Users\*\AppData\Roaming\nvm`, `C:\nvm4w\nodejs`, and `%NVM_HOME%`. When spawning a process, WinPM automatically prepends the interpreter's parent directory to the child's `Path` environment variable so sub-processes resolve the exact runtime version.
- **Real-Time WebSocket Log Streaming & Rotation:** Captures `stdout` and `stderr` asynchronously with optional `[YYYY-MM-DD HH:MM:SS]` (`--time` / `log_timestamps`) prefixing, streams live lines over WebSockets (`/api/processes/:id/logs/stream`), serves the last 500 historical lines via REST, and rotates on-disk logs automatically at **10 MB** (retaining **5 backups**).
- **Crash Resilience with Exponential Backoff:** Automatically restarts crashed processes using configurable `restart_delay_ms` with exponential backoff ($\text{delay} \times 2^{\text{attempt}-1}$, capped at 5 minutes) up to `max_restarts`, resetting the failure counter automatically after 60 seconds of healthy uptime.
- **Multi-Account Support & Role-Based Access Control (RBAC):** Supports multiple team members authenticated via JWT (`24h` expiry, backed by a persistent secret at `C:\ProgramData\WinPM\jwt.secret`) with three distinct roles:
  - **`Admin`**: Full system access, including user account creation, role assignment, password resets, and deletions.
  - **`Operator`**: Create, edit, start, stop, restart, and delete processes; manage runtimes; import ecosystems.
  - **`Viewer`**: Read-only visibility into process telemetry, live/historical logs, runtimes, audit logs, and ecosystem exports.
- **Immutable Audit Logging:** Automatically records all logins, process lifecycle mutations, runtime registrations, ecosystem imports, and user management actions in SQLite (`audit_logs`).
- **PM2 & WinPM Ecosystem JSON Import/Export:** Export your entire process fleet to JSON or import existing WinPM backups and standard PM2 `ecosystem.config.json` files (`apps`, `script`, `args`, `cwd`, `interpreter`, `env`).

### System Architecture Diagram

```mermaid
flowchart TB
    %% Theme-friendly styles for GitHub Light & Dark modes
    classDef userStyle fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#f8fafc
    classDef coreStyle fill:#312e81,stroke:#818cf8,stroke-width:2px,color:#f8fafc
    classDef storageStyle fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#f8fafc
    classDef jobStyle fill:#431407,stroke:#fb923c,stroke-width:2px,color:#f8fafc
    classDef subgraphStyle fill:transparent,stroke:#64748b,stroke-width:1.5px,stroke-dasharray: 5 5

    subgraph Users ["👥 Multi-Account & Team Access Layer"]
        direction LR
        U1["Windows Account A<br/>(Local Browser)"]:::userStyle
        U2["Windows Account B<br/>(RDP / Switched Session)"]:::userStyle
        U3["Remote Team Members<br/>(LAN Workstation)"]:::userStyle
    end

    subgraph Core ["⚙️ WinPM.exe — Centralized Windows Service (Session 0 / LocalSystem)"]
        direction TB
        API["Embedded Web UI & Axum API<br/>• JWT Auth & RBAC (Admin / Operator / Viewer)<br/>• NVM Auto-Scanner & Ecosystem JSON"]:::coreStyle
        SUP["Process Supervisor Engine<br/>• Crash Recovery & Exponential Backoff<br/>• Async Log Streamer (--time Timestamps)<br/>• Automatic Runtime PATH Injection"]:::coreStyle
        JOB["Windows Job Objects Controller<br/>• JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE<br/>• Atomic Process Tree Containment"]:::coreStyle

        API <-->|"Control Commands & Live Metrics"| SUP
        SUP <-->|"Bind & Terminate Handles"| JOB
    end

    subgraph Storage ["💾 Centralized Data Storage (C:\ProgramData\WinPM\)"]
        direction TB
        DB[("SQLite DB (winpm.db)<br/>• Process Configs & Runtimes<br/>• Users & Immutable Audit Logs")]:::storageStyle
        LOGS["Rotating Log Files (\logs\*.log)<br/>• 10 MB Size Rotation<br/>• 5 Historical Backups"]:::storageStyle
    end

    subgraph Apps ["🚀 Isolated Managed Process Trees"]
        direction LR
        subgraph Job1 ["Job Object #1"]
            APP1["Node.js v22.20 (via NVM)<br/>• reportsvc (Parent)<br/>• Worker Child Processes"]:::jobStyle
        end
        subgraph Job2 ["Job Object #2"]
            APP2["Python 3.12 Runtime<br/>• data-sync (Parent)<br/>• Subprocess Workers"]:::jobStyle
        end
    end

    %% Connections
    U1 & U2 & U3 <-->|"HTTP REST & WebSocket (:9876)"| API
    API <-->|"Read/Write State & Audit Trail"| DB
    SUP -->|"Append & Rotate Logs"| LOGS
    JOB ==>|"Spawn & Isolate"| Job1
    JOB ==>|"Spawn & Isolate"| Job2

    class Users,Core,Storage,Apps,Job1,Job2 subgraphStyle
```

---

## 2. Prerequisites

To compile WinPM from source on Windows, ensure the following tools are installed:

1. **Operating System:** Windows 10, Windows 11, or Windows Server 2016 / 2019 / 2022 (x64).
2. **Microsoft C++ Build Tools:**
   - Install [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) and select the **"Desktop development with C++"** workload (provides `link.exe` and the Windows SDK required by `windows` and `rusqlite` bundled compilation).
3. **Rust Toolchain (`rustup`):**
   - Install Rust (Edition 2021+, `stable-x86_64-pc-windows-msvc`) via [rustup.rs](https://rustup.rs/):
     ```powershell
     winget install Rustlang.Rustup
     rustup default stable-x86_64-pc-windows-msvc
     ```

---

## 3. Building from Source

Because `rusqlite` uses the `bundled` feature and `rust-embed` compiles `assets/index.html` directly into the binary, the resulting executable is completely self-contained with zero external DLL or asset dependencies.

```powershell
# Clone or navigate to the WinPM project directory
cd winpm

# Build the optimized release executable
cargo build --release
```

Once compilation finishes, the standalone binary is located at:

```text
.\target\release\winpm.exe
```

---

## 4. Installation & Setup Guide

### Step 1: Testing in Foreground Mode (`run`)

Before registering WinPM as a background service, verify your firewall rules, port binding, and process configurations in interactive console mode:

```powershell
.\target\release\winpm.exe run --port 9876
```

1. Open your browser and navigate to **`http://localhost:9876`** (or `http://<SERVER_IP>:9876` from another workstation on your network).
2. Sign in with the seeded default administrator credentials:
   - **Username:** `admin`
   - **Password:** `admin123`
3. *(Recommended)* Navigate to the **Users** tab immediately after first login to change the default `admin` password and create individual `Operator` or `Viewer` accounts for your team.
4. Press `Ctrl+C` in the terminal when finished testing; WinPM will gracefully terminate all child Job Objects before exiting.

### Step 2: Installing as a Permanent Windows Service (`install`)

1. Copy `winpm.exe` to a permanent system directory (for example, `C:\Program Files\WinPM\winpm.exe`).
2. Open **PowerShell as Administrator** and run:

```powershell
New-Item -ItemType Directory -Force -Path "C:\Program Files\WinPM"
Copy-Item ".\target\release\winpm.exe" "C:\Program Files\WinPM\winpm.exe"

# Register WinPM as an Auto-Start LocalSystem service on port 9876
& "C:\Program Files\WinPM\winpm.exe" install --port 9876

# Verify service status (install attempts an automatic start; use Start-Service if needed)
Start-Service -Name "WinPM"
Get-Service -Name "WinPM"
```

> **Note:** On boot or service start, WinPM automatically loads every process in SQLite configured with `auto_start = true` and launches it inside Session 0.

---

## 5. CLI Reference Table

All subcommands and options implemented in `src/main.rs`:

| Command | Flags | Default | Privilege | Description |
| :--- | :--- | :--- | :--- | :--- |
| `winpm install` | `-p, --port <PORT>` | `9876` | **Administrator** | Registers `WinPM` with the Windows SCM as an `AutoStart` `LocalSystem` service (`winpm service --port <PORT>`), sets 5s/15s/30s SCM crash recovery actions, and starts the service. |
| `winpm uninstall` | *(none)* | — | **Administrator** | Gracefully stops the `WinPM` Windows Service (terminating all active child Job Objects) and removes the service registration from SCM. |
| `winpm run` | `-p, --port <PORT>` | `9876` | Standard / Admin | Runs WinPM interactively in the foreground console for testing and debugging. Stops all child Job Objects on `Ctrl+C`. |
| `winpm service` | `-p, --port <PORT>` | `9876` | **SCM Only** | Internal entry point invoked by the Windows Service Control Manager (`StartPending` $\rightarrow$ `Running` $\rightarrow$ `StopPending` $\rightarrow$ `Stopped`). Do not invoke manually from a terminal. |
| `winpm --help` | `-h, --help` | — | Any | Displays CLI usage, subcommands, and flag descriptions. |
| `winpm --version` | `-V, --version` | — | Any | Displays the compiled WinPM binary version. |

---

## 6. Data & Logs Directory Structure

WinPM stores all persistent state, cryptographic secrets, service diagnostics, and rotated application logs under `C:\ProgramData\WinPM` (created automatically on first startup):

```text
C:\ProgramData\WinPM\
├── winpm.db                  # SQLite database (WAL mode: processes, runtimes, users, audit_logs)
├── winpm.db-wal              # SQLite Write-Ahead Log (active during runtime)
├── winpm.db-shm              # SQLite Shared Memory index (active during runtime)
├── jwt.secret                # Auto-generated 256-bit random JWT signing key (persists sessions across restarts)
├── service.log               # Headless Session 0 service lifecycle & error diagnostics
└── logs\                     # Per-process stdout/stderr logs (10 MB rotation, 5 backups retained)
    ├── api-gateway.log       # Active log stream for process "api-gateway"
    ├── api-gateway.log.1     # Most recent rotated 10 MB archive
    ├── api-gateway.log.2
    ├── api-gateway.log.3
    ├── api-gateway.log.4
    └── api-gateway.log.5     # Oldest retained archive (purged on next rotation)
```

---

## 7. Upgrading / Updating Guide

Because all process configurations, user accounts, JWT keys, and logs live outside the binary in `C:\ProgramData\WinPM\`, you can upgrade `winpm.exe` in place with zero data loss:

1. **Build or download the new `winpm.exe` release binary:**
   ```powershell
   cargo build --release
   ```
2. **Stop the running `WinPM` Windows Service** (this releases the Windows file lock on `winpm.exe` and cleanly terminates all managed Job Objects):
   ```powershell
   Stop-Service -Name "WinPM"
   ```
3. *(Optional)* Back up your SQLite database before replacing the executable:
   ```powershell
   Copy-Item "C:\ProgramData\WinPM\winpm.db" "C:\ProgramData\WinPM\winpm.db.bak"
   ```
4. **Replace the executable** with the newly compiled binary:
   ```powershell
   Copy-Item -Force ".\target\release\winpm.exe" "C:\Program Files\WinPM\winpm.exe"
   ```
5. **Start the `WinPM` service again** (all `auto_start` processes and active user JWT sessions will resume automatically):
   ```powershell
   Start-Service -Name "WinPM"
   Get-Service -Name "WinPM"
   ```

---

## Appendix: REST & WebSocket API Quick Reference

All endpoints under `/api/*` (except `POST /api/login`) require `Authorization: Bearer <token>` (or `?token=<jwt>` for WebSocket upgrades).

| Method | Endpoint | Min Role | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/login` | Public | Authenticates `username` & `password`, returns signed 24h JWT. |
| `GET` | `/api/me` | Viewer | Returns current authenticated user claims (`id`, `username`, `role`). |
| `GET` | `/api/processes` | Viewer | Lists all processes merged with live `PID`, `status`, `cpu_usage`, `memory_bytes`, `uptime_secs`. |
| `POST` | `/api/processes` | Operator | Creates a new managed process configuration (and optionally starts it). |
| `PUT` | `/api/processes/:id` | Operator | Updates process config; automatically restarts if currently `ONLINE`. |
| `DELETE` | `/api/processes/:id` | Operator | Terminates Job Object tree and deletes process from SQLite. |
| `POST` | `/api/processes/:id/start` | Operator | Starts process inside a dedicated Windows Job Object. |
| `POST` | `/api/processes/:id/stop` | Operator | Stops process and kills entire child process tree. |
| `POST` | `/api/processes/:id/restart` | Operator | Restarts process and resets consecutive failure counters. |
| `GET` | `/api/processes/:id/logs/history` | Viewer | Returns last `N` lines (`?lines=500` default) from disk log. |
| `GET` | `/api/processes/:id/logs/stream` | Viewer | WebSocket stream emitting real-time JSON `LogEvent` frames. |
| `GET` / `POST` | `/api/runtimes` | Viewer / Operator | Lists or registers named runtime aliases (`node-20.11`, `python-3.12`, etc.). |
| `DELETE` | `/api/runtimes/:id` | Operator | Deletes a registered runtime alias. |
| `POST` | `/api/runtimes/scan-nvm` | Operator | Scans host NVM directories (`base_path` optional) for `node.exe` versions. |
| `GET` / `POST` | `/api/ecosystem/export` \| `import` | Viewer / Operator | Exports or imports WinPM / PM2 `ecosystem.config.json` definitions. |
| `GET` / `POST` | `/api/users` | Admin | Lists team users or creates a new user account. |
| `PUT` / `DELETE` | `/api/users/:id` | Admin | Updates user role/password or deletes user (with last-Admin protection). |
| `GET` | `/api/audit-logs` | Viewer | Queries paginated audit history (`?limit=100&offset=0&process=<name>`). |