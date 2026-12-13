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