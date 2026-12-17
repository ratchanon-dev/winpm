# WinPM — Windows Centralized Process Manager

[![Rust](https://img.shields.io/badge/Rust-2021%2B-orange?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Server-0078D6?logo=windows)](https://learn.microsoft.com/en-us/windows/)
[![Architecture](https://img.shields.io/badge/Service-Session%200%20%7C%20Job%20Objects-indigo)]()
[![UI](https://img.shields.io/badge/Dashboard-Embedded%20Web%20UI-10B981)]()

**WinPM** is a single-binary, Windows-native centralized process manager (designed as a modern, zero-dependency replacement for PM2 on Windows). Written in Rust, it runs natively as a **Windows Service in Session 0** under `LocalSystem`, isolates every managed application tree inside a dedicated **Windows Job Object**, rotates logs daily with configurable retention, supports **One-Click PM2 Auto-Migration**, and serves an **embedded Web Dashboard** (`rust-embed`) on default port `9876`.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Client["Admin / Operator Browser & CLI"]
        UI["Embedded Web Dashboard<br/>(HTML + Alpine.js)"]
        CLI["WinPM CLI<br/>(install / run / migrate-pm2)"]
    end

    subgraph WinPM["WinPM Service (Windows Session 0 - LocalSystem)"]
        API["Axum HTTP & WebSocket Server<br/>(Default Port: 9876 | JWT + Ed25519 Access Pass + RBAC)"]
        Migrator["PM2 Auto-Migration Engine<br/>(dump.pm2 Scanner & Runtime Matcher)"]
        LogMgr["Daily Log Writer & Retention Worker<br/>(Midnight Rollover | Default: 10 Days)"]
        PM["Process Supervisor & Crash Recovery"]
    end

    subgraph Storage["Persistent State (C:\ProgramData\WinPM)"]
        DB[("SQLite (winpm.db)<br/>Processes, Runtimes, Settings, Users, Audit")]
        Logs[("Daily Logs<br/>&lt;name&gt;-YYYY-MM-DD.log")]
        PubKey["pass_public.pem<br/>(Optional Ed25519 Key Override)"]
    end

    subgraph Jobs["Windows Kernel Job Objects (KILL_ON_JOB_CLOSE)"]
        J1["Job Object #1<br/>lis_backend (Node 16)"]
        J2["Job Object #2<br/>lis_online_backend (Node 16)"]
        J3["Job Object #3..N<br/>Microservices (Node 22 / Python)"]
    end

    LegacyPM2[("Legacy PM2 Homes<br/>%PM2_HOME% / .pm2 / dump.pm2")]

    UI <-->|"REST API & Live WS Log Stream"| API
    CLI -->|"Local API / Direct SQLite"| API
    API <--> DB
    API --> Migrator
    API --> PM
    Migrator -.->|"Auto-Discover & Import"| LegacyPM2
    PM -->|"Spawn & Isolate"| J1 & J2 & J3
    J1 & J2 & J3 -->|"stdout / stderr"| LogMgr
    LogMgr --> Logs
    LogMgr -.->|"Real-Time Broadcast"| API
```

---

## 1. Overview & Key Features

* **Centralized Session 0 Windows Service:** Runs headless at OS boot (`AutoStart`) under `NT AUTHORITY\LocalSystem`, ensuring business services stay online across RDP disconnects, user logoffs, and account switches.
* **Windows Job Object Process Isolation:** Every spawned process is assigned to a Win32 `JobObject` configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Stopping, restarting, or uninstalling guarantees atomic termination of the root process and every descendant child process (`cmd.exe`, `node.exe`, `python.exe`, etc.) with zero orphaned processes.
* **Embedded Web Dashboard & Role-Based Access Control (RBAC):** Single-executable HTTP/WebSocket server (`default port: 9876`) with JWT authentication (`24h` expiry, persisted via `C:\ProgramData\WinPM\jwt.secret`) and three RBAC roles:
  * **`Admin`**: Full system access, global log retention policy management, and user account management.
  * **`Operator`**: Create, edit, start, stop, restart, and delete processes; manage runtimes/NVM; run PM2 migrations and ecosystem imports.
  * **`Viewer`**: Read-only access to live metrics, real-time and historical daily logs, runtimes, audit logs, and ecosystem exports.
* **Offline Central Access Pass Authentication (Ed25519 SSO):**
  * Allows engineers to sign in offline using short-lived Ed25519 (`EdDSA`) signed JWTs (`iss: winpm-central-auth`, `exp` validated with 120s leeway, roles: `Admin` / `Operator` / `Viewer`).
  * Loads the Ed25519 SPKI public key on startup in priority order: `C:\ProgramData\WinPM\pass_public.pem` → environment variable `WINPM_PASS_PUBLIC_KEY` → built-in `DEFAULT_PASS_PUBLIC_KEY`.
  * Issues a local WinPM session JWT (`id: 0`, `username: <email>`) capped at **9 hours** (or remaining pass lifetime) and logs `LOGIN_PASS` plus every subsequent action under the engineer's exact `@fellowlis.com` email.
  * Can be toggled at runtime via the Admin **Settings** tab (`PUT /api/settings`) without restarting the Windows Service; displays an **`SSO Pass`** badge in the top header bar.
* **Persistent Process Desired State (Respect Manual Stop Across Reboots):**
  * Tracks a `desired_state` column (`'running'` / `'stopped'`) in SQLite (`winpm.db`) with an automatic, idempotent schema migration for existing databases.
  * **Start** / **Restart** persists `desired_state = 'running'`; **Stop** persists `desired_state = 'stopped'`.
  * On daemon/service boot, WinPM only auto-starts processes where **`auto_start == true` AND `desired_state == 'running'`**, keeping manually stopped services stopped across reboots and service restarts with a visual **"Stays stopped on reboot"** indicator in the Web UI.
* **Immutable Audit Logging:** Records every login, settings update, PM2 migration, process lifecycle action, runtime registration, and user mutation in SQLite (`C:\ProgramData\WinPM\winpm.db`).
* **Daily Log Rotation & Configurable Retention:**
  * Writes per-process daily log files under `C:\ProgramData\WinPM\logs\<process-name>-YYYY-MM-DD.log` with optional `[YYYY-MM-DD HH:MM:SS]` (`--time` / `log_timestamps`) prefixing.
  * Rolls over seamlessly at local midnight without dropping active WebSocket log subscribers.
  * Supports a global retention policy (`default: 10` days, configurable `1–365` days via `PUT /api/settings` or the top dashboard bar) as well as per-process `log_retention_days` overrides.
  * Includes continuous cross-midnight log backfill, a historical date selector dropdown, search filtering, and one-click raw `.log` downloads in the Web UI.
* **One-Click PM2 Auto-Migration (Web UI & CLI):**
  * Automatically discovers existing Windows PM2 installations across `%PM2_HOME%`, `C:\Users\*\.pm2`, `%USERPROFILE%\.pm2`, `D:\Firmer\.pm2_local`, `D:\Firmer\.pm2_online`, and custom paths.
  * Parses `dump.pm2` files, maps `pm_exec_path`, `args`, `pm_cwd`, and `exec_interpreter`, strips internal PM2/Windows environment noise while retaining user application variables (`PORT`, `NODE_ENV`, `MONGO_URI`, `DB_URI`, `SECRET_KEY`, `DOTENV_CONFIG_PATH`, `CORS_ORIGIN`, `NODE_OPTIONS`, etc.), and merges PM2 `node_args` into `NODE_OPTIONS`.
  * Matches discovered interpreters against existing WinPM runtimes or auto-registers on-disk `.exe` binaries automatically.
  * Supports selective app import, `skip` vs. `overwrite` conflict resolution, immediate startup inside Session 0 Job Objects, and optional `pm2 kill` cleanup of old PM2 daemons.
* **Multi-Runtime & Cross-Profile NVM Auto-Scanner:** Auto-discovers `node.exe` versions across `C:\Users\*\AppData\Local\nvm`, `C:\Users\*\AppData\Roaming\nvm`, `C:\nvm4w\nodejs`, and `%NVM_HOME%`, or registers custom Python, Deno, Bun, Go, and native `.exe` runtimes.

---

## 2. Prerequisites & Building from Source

### Build Machine Prerequisites

1. **Operating System:** Windows 10, Windows 11, or Windows Server 2016 / 2019 / 2022+ (x64).
2. **Microsoft C++ Build Tools:**
   * Install [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the **"Desktop development with C++"** workload (provides `link.exe` and Windows SDK headers required by `windows` and bundled `rusqlite`).
3. **Rust Toolchain (`rustup`):**
   * Install Rust (Edition 2021+, `stable-x86_64-pc-windows-msvc`) via [rustup.rs](https://rustup.rs/):
     ```powershell
     winget install Rustlang.Rustup
     rustup default stable-x86_64-pc-windows-msvc
     ```

### Compiling the Single-Binary Release

Because SQLite (`rusqlite` bundled) and the Web UI (`rust-embed` from `assets/index.html`) are compiled directly into the executable, **target deployment servers require zero build tools, runtimes, or external files—only the compiled `winpm.exe` binary**.

```powershell
# Navigate to the WinPM repository root
cd winpm

# Build the optimized standalone release executable
cargo build --release
```

Output binary path:

```text
.\target\release\winpm.exe
```

---

## 3. CLI Commands & Usage

### Service & Runtime Management

```powershell
# Run WinPM interactively in the foreground console (default port: 9876)
.\target\release\winpm.exe run --port 9876

# Install and start WinPM as an Auto-Start Session 0 Windows Service (requires Administrator)
.\target\release\winpm.exe install --port 9876

# Stop the service (terminating all child Job Objects) and remove it from SCM (requires Administrator)
.\target\release\winpm.exe uninstall
```

### One-Click Unattended PM2 Migration (`migrate-pm2`)

Migrate existing PM2 processes directly from deployment scripts or an administrative terminal. If a live WinPM service or console instance is running on `--port`, `winpm migrate-pm2` communicates with it over `127.0.0.1` so new processes spawn immediately in live Job Objects; otherwise, it updates `C:\ProgramData\WinPM\winpm.db` and starts/reloads the installed Windows Service if present.

```powershell
# Auto-discover standard PM2 homes, import new processes, and start them immediately
.\target\release\winpm.exe migrate-pm2

# Scan additional custom PM2_HOME directories (repeatable), stop old PM2 daemons, and overwrite conflicts
.\target\release\winpm.exe migrate-pm2 `
  --pm2-home "D:\Apps\.pm2_prod" `
  --pm2-home "E:\Services\.pm2" `
  --stop-old `
  --overwrite

# Import processes into SQLite without starting them immediately
.\target\release\winpm.exe migrate-pm2 --no-start
```

### CLI Reference Table

| Command | Flags | Default | Privilege | Description |
| :--- | :--- | :--- | :--- | :--- |
| `winpm install` | `-p, --port <PORT>` | `9876` | Administrator | Registers WinPM with Windows SCM (`AutoStart`, `LocalSystem`, `5s/15s/30s` crash recovery) and starts the service. |
| `winpm uninstall` | *(none)* | — | Administrator | Gracefully stops WinPM (terminating all Job Objects) and deletes the Windows Service. |
| `winpm run` | `-p, --port <PORT>` | `9876` | Standard / Admin | Runs WinPM in foreground console mode; stops all child Job Objects on `Ctrl+C`. |
| `winpm migrate-pm2` | `--pm2-home <PATH>` (repeatable)<br>`--stop-old`<br>`--no-start`<br>`--overwrite`<br>`-p, --port <PORT>` | `port = 9876`<br>`skip conflicts`<br>`start = true` | Standard / Admin | Scans Windows PM2 `dump.pm2` files, auto-registers runtimes, migrates process configs/env vars, optionally runs `pm2 kill`, and starts processes. |
| `winpm service` | `-p, --port <PORT>` | `9876` | SCM Only | Internal entry point invoked by Windows SCM (`StartPending` $\rightarrow$ `Running` $\rightarrow$ `StopPending` $\rightarrow$ `Stopped`). |

---

## 4. Data & Daily Logs Directory Layout

All persistent state and daily logs are stored under `C:\ProgramData\WinPM\`:

```text
C:\ProgramData\WinPM\
├── winpm.db                         # SQLite database (processes, settings, runtimes, users, audit_logs)
├── winpm.db-wal                     # SQLite Write-Ahead Log
├── winpm.db-shm                     # SQLite Shared Memory index
├── jwt.secret                       # Auto-generated 256-bit JWT signing key
├── pass_public.pem                  # Optional Ed25519 SPKI public key for Access Pass SSO
├── service.log                      # Session 0 service lifecycle diagnostics
└── logs\                            # Per-process daily rotating logs
    ├── api-gateway-2026-12-13.log   # Today's active log file
    ├── api-gateway-2026-12-12.log   # Previous day's retained log file
    └── ...                          # Automatically pruned after effective retention days (default: 10)
```

---

## 4.1 Environment Variables & Runtime Toggle

| Variable | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `WINPM_JWT_SECRET` | String (≥ 32 bytes) | `C:\ProgramData\WinPM\jwt.secret` | Overrides the local HMAC secret used to sign WinPM session JWTs. |
| `WINPM_PASS_PUBLIC_KEY` | Ed25519 SPKI PEM | Built-in `DEFAULT_PASS_PUBLIC_KEY` | Used if `C:\ProgramData\WinPM\pass_public.pem` is not present. |
| `WINPM_PASS_AUTH_ENABLED` | `true`/`1` or `false`/`0` | `true` | Initial seed value for `pass_auth_enabled` in SQLite when not yet configured. |

---

## 5. REST & WebSocket API Reference

All endpoints under `/api/*` (except `GET /api/auth/config`, `POST /api/login`, and `POST /api/login/pass`) require `Authorization: Bearer <token>` (or `?token=<jwt>` for WebSocket upgrades and `.log` downloads).

| Category | Method | Endpoint | Min Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Auth** | `GET` | `/api/auth/config` | Public | Returns `{ "pass_auth_enabled": true|false }` to configure the login screen. |
| **Auth** | `POST` | `/api/login` | Public | Authenticates username & password; returns a signed 24h JWT. |
| **Auth** | `POST` | `/api/login/pass` | Public | Verifies an Ed25519 Access Pass JWT (`pass_token`), returns a session JWT (max 9h), and logs `LOGIN_PASS` (`403` if disabled). |
| **Auth** | `GET` | `/api/me` | Viewer | Returns the authenticated user's `id`, `username`, `role`, and `expires_at`. |
| **Settings** | `GET` | `/api/settings` | Viewer | Retrieves global configuration (`log_retention_days`, `pass_auth_enabled`). |
| **Settings** | `PUT` | `/api/settings` | Admin | Updates `log_retention_days` (`1–365`) and/or `pass_auth_enabled` (`true`/`false`) at runtime without restarting the service. |
| **Processes** | `GET` | `/api/processes` | Viewer | Lists all processes with live `pid`, `status`, `cpu_usage`, `memory_bytes`, `uptime_secs`, and `active_log_file`. |
| **Processes** | `POST` | `/api/processes` | Operator | Creates a new process configuration (including optional `log_retention_days` override) and optionally starts it. |
| **Processes** | `GET` | `/api/processes/:id` | Viewer | Retrieves a single process snapshot by ID. |
| **Processes** | `PUT` | `/api/processes/:id` | Operator | Updates process configuration; automatically restarts if currently `ONLINE`. |
| **Processes** | `DELETE` | `/api/processes/:id` | Operator | Terminates the Windows Job Object tree and deletes the process from SQLite. |
| **Processes** | `POST` | `/api/processes/:id/start` | Operator | Persists `desired_state = 'running'` and spawns the process inside a dedicated Windows Job Object. |
| **Processes** | `POST` | `/api/processes/:id/stop` | Operator | Persists `desired_state = 'stopped'`, stops the process, and terminates its entire child process tree. |
| **Processes** | `POST` | `/api/processes/:id/restart` | Operator | Persists `desired_state = 'running'`, stops and restarts the process, resetting consecutive failure counts. |
| **Logs** | `GET` | `/api/processes/:id/logs/dates` | Viewer | Lists retained `YYYY-MM-DD` log dates and active filename for a process. |
| **Logs** | `GET` | `/api/processes/:id/logs/history` | Viewer | Reads historical log lines (`?lines=500` continuous cross-midnight backfill, or `?date=YYYY-MM-DD`). |
| **Logs** | `GET` | `/api/processes/:id/logs/download` | Viewer | Downloads the raw daily `.log` file (`?date=YYYY-MM-DD`, defaults to today). |
| **Logs** | `GET (WS)` | `/api/processes/:id/logs/stream` | Viewer | Live WebSocket stream emitting JSON `LogEvent` frames across midnight rollovers. |
| **Runtimes** | `GET / POST` | `/api/runtimes` | Viewer / Operator | Lists or registers named runtime aliases (`node-20.11`, `python-3.12`, etc.). |
| **Runtimes** | `DELETE` | `/api/runtimes/:id` | Operator | Deletes a registered runtime alias. |
| **Runtimes** | `POST` | `/api/runtimes/scan-nvm` | Operator | Scans host NVM directories (`base_path` optional) and registers discovered `node.exe` binaries. |
| **Ecosystem** | `GET` | `/api/ecosystem/export` | Viewer | Exports all processes and retention settings as WinPM / PM2-compatible JSON. |
| **Ecosystem** | `POST` | `/api/ecosystem/import` | Operator | Imports WinPM export JSON or PM2 `ecosystem.config.json` (`apps`). |
| **PM2 Migrate** | `GET` | `/api/migrate/pm2/scan` | Operator | Scans standard & `?custom_pm2_homes=...` directories, parses `dump.pm2`, filters env vars, and previews runtime matches. |
| **PM2 Migrate** | `POST` | `/api/migrate/pm2` | Operator | Executes PM2 migration (`custom_pm2_homes`, `selected_names`, `conflict_strategy`, `start_immediately`, `stop_old_pm2`). |
| **Users** | `GET / POST` | `/api/users` | Admin | Lists team accounts or creates a new user with `Admin`, `Operator`, or `Viewer` role. |
| **Users** | `PUT / DELETE` | `/api/users/:id` | Admin | Updates user role/password or deletes a user (prevents deleting or demoting the last Admin). |
| **Audit** | `GET` | `/api/audit-logs` | Viewer | Queries immutable audit records (`?limit=100&offset=0&process=<name>`). |

---

## 6. Security & Production Hardening Notes

1. **Change Default Administrator Credentials Immediately:**
   * On initial database creation, WinPM seeds a default Admin user (`admin` / `admin123`). Log into the Web Dashboard immediately after installation, open the **Users** tab, reset the `admin` password to a strong unique passphrase, and create separate least-privilege `Operator` and `Viewer` accounts for team members.
2. **Restrict Filesystem ACLs on `C:\ProgramData\WinPM`:**
   * `C:\ProgramData\WinPM` stores `winpm.db` (containing environment variables, secrets, and Argon2 password hashes), `jwt.secret`, and application logs. Lock down directory permissions so only `SYSTEM` and `Administrators` can read or modify its contents:
     ```powershell
     icacls "C:\ProgramData\WinPM" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
     ```
3. **Protect the Ed25519 Access Pass Public Key (Optional):**
   * If overriding the built-in public key, place your SPKI PEM file at `C:\ProgramData\WinPM\pass_public.pem` under the same `SYSTEM` / `Administrators` ACL restrictions, or disable Access Pass authentication at any time via the **Settings** tab or `WINPM_PASS_AUTH_ENABLED=false` on initial startup.
4. **Configure Windows Defender Firewall Rules (Port `9876`):**
   * By default, WinPM binds to `0.0.0.0:9876`. Restrict inbound access to your internal management subnet or VPN interface rather than exposing the dashboard to untrusted networks:
     ```powershell
     # Allow inbound TCP 9876 only from your trusted LAN/management subnet
     New-NetFirewallRule `
       -DisplayName "WinPM Web Dashboard (LAN Only)" `
       -Direction Inbound `
       -Protocol TCP `
       -LocalPort 9876 `
       -RemoteAddress 10.0.0.0/8,192.168.0.0/16 `
       -Action Allow
     ```
5. **TLS / HTTPS Termination for Remote Access:**
   * When accessing WinPM over non-loopback networks, place a local TLS reverse proxy (such as IIS ARR, Caddy, or Nginx on `127.0.0.1`) in front of `http://127.0.0.1:9876` with WebSocket upgrade forwarding enabled (`Upgrade` / `Connection`) so JWT bearer tokens and live log streams are encrypted in transit.