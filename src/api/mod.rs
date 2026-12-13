use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    async_trait,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        FromRequestParts, Path as AxumPath, Query, State,
    },
    http::{header, request::Parts, HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand_core::{OsRng, RngCore};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

use crate::db::{
    AuditLog, Database, DbError, NewProcessConfig, NewRuntime, Role, Runtime, User,
};
use crate::process::{ProcessManager, ProcessSnapshot};

const JWT_SECRET_PATH: &str = r"C:\ProgramData\WinPM\jwt.secret";

#[derive(RustEmbed)]
#[folder = "assets/"]
struct EmbeddedAssets;

// ============================================================================
// Shared Application State
// ============================================================================

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub pm: ProcessManager,
    pub jwt_secret: Arc<Vec<u8>>,
}

impl AppState {
    pub fn new(db: Database, pm: ProcessManager) -> Self {
        let secret = load_or_create_jwt_secret();
        Self {
            db,
            pm,
            jwt_secret: Arc::new(secret),
        }
    }
}

/// Loads a persistent 256-bit random JWT secret from `C:\ProgramData\WinPM\jwt.secret`
/// (or environment variable `WINPM_JWT_SECRET`), generating one if absent so active
/// browser tokens survive service restarts.
fn load_or_create_jwt_secret() -> Vec<u8> {
    if let Ok(env_secret) = std::env::var("WINPM_JWT_SECRET") {
        if !env_secret.trim().is_empty() {
            return env_secret.into_bytes();
        }
    }

    let path = Path::new(JWT_SECRET_PATH);
    if let Ok(existing) = fs::read(path) {
        if existing.len() >= 32 {
            return existing;
        }
    }

    let mut random_bytes = vec![0u8; 32];
    OsRng.fill_bytes(&mut random_bytes);

    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, &random_bytes);

    random_bytes
}

// ============================================================================
// Unified API Error Handling
// ============================================================================

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
        }
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
        }
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(json!({
            "error": self.message,
            "status": self.status.as_u16()
        }));
        (self.status, body).into_response()
    }
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound(msg) => Self::not_found(msg),
            DbError::InvalidRole(msg) => Self::bad_request(format!("Invalid role: {msg}")),
            DbError::Sqlite(ref sql_err) => {
                let text = sql_err.to_string();
                if text.contains("UNIQUE constraint failed") {
                    Self::conflict(format!("Duplicate resource conflict: {text}"))
                } else {
                    Self::internal(format!("Database error: {text}"))
                }
            }
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        let msg = err.to_string();
        if msg.contains("not found") {
            Self::not_found(msg)
        } else {
            Self::internal(msg)
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ============================================================================
// JWT Claims & Role Extractors / Middleware
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub uid: i64,
    pub role: Role,
    pub exp: usize,
    pub iat: usize,
}

impl Claims {
    pub fn require_operator(&self) -> ApiResult<()> {
        if self.role.can_operate() {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "Operator or Admin role required for this action",
            ))
        }
    }

    pub fn require_admin(&self) -> ApiResult<()> {
        if self.role.is_admin() {
            Ok(())
        } else {
            Err(ApiError::forbidden("Admin role required for this action"))
        }
    }
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    token: Option<String>,
}

/// Extractor verifying JWT from `Authorization: Bearer <token>` OR `?token=<jwt>`
/// (the query parameter fallback enables browser `WebSocket` connections).
#[derive(Debug, Clone)]
pub struct AuthUser(pub Claims);

#[async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer_token(&parts.headers)
            .or_else(|| {
                Query::<TokenQuery>::try_from_uri(&parts.uri)
                    .ok()
                    .and_then(|q| q.0.token)
            })
            .ok_or_else(|| ApiError::unauthorized("Missing Authorization Bearer token"))?;

        let token_data = decode::<Claims>(
            &token,
            &DecodingKey::from_secret(&state.jwt_secret),
            &Validation::default(),
        )
        .map_err(|e| ApiError::unauthorized(format!("Invalid or expired token: {e}")))?;

        Ok(AuthUser(token_data.claims))
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

// ============================================================================
// Router Construction
// ============================================================================

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let api_routes = Router::new()
        // Auth
        .route("/login", post(login_handler))
        .route("/me", get(me_handler))
        // Processes
        .route(
            "/processes",
            get(list_processes_handler).post(create_process_handler),
        )
        .route(
            "/processes/:id",
            get(get_process_handler)
                .put(update_process_handler)
                .delete(delete_process_handler),
        )
        .route("/processes/:id/start", post(start_process_handler))
        .route("/processes/:id/stop", post(stop_process_handler))
        .route("/processes/:id/restart", post(restart_process_handler))
        .route(
            "/processes/:id/logs/history",
            get(process_logs_history_handler),
        )
        .route(
            "/processes/:id/logs/stream",
            get(process_logs_stream_handler),
        )
        // Runtimes & NVM Discovery
        .route(
            "/runtimes",
            get(list_runtimes_handler).post(create_runtime_handler),
        )
        .route("/runtimes/:id", delete(delete_runtime_handler))
        .route("/runtimes/scan-nvm", post(scan_nvm_handler))
        // Ecosystem Import / Export
        .route("/ecosystem/export", get(export_ecosystem_handler))
        .route("/ecosystem/import", post(import_ecosystem_handler))
        // Users (Admin only)
        .route("/users", get(list_users_handler).post(create_user_handler))
        .route(
            "/users/:id",
            put(update_user_handler).delete(delete_user_handler),
        )
        // Audit Logs
        .route("/audit-logs", get(list_audit_logs_handler));

    Router::new()
        .nest("/api", api_routes)
        .fallback(static_asset_handler)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// ============================================================================
// Embedded Dashboard Asset Handler (`rust-embed`)
// ============================================================================

async fn static_asset_handler(uri: Uri) -> impl IntoResponse {
    let raw_path = uri.path().trim_start_matches('/');
    let requested = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some(asset) = EmbeddedAssets::get(requested) {
        let mime = mime_guess::from_path(requested).first_or_octet_stream();
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime.as_ref().to_string())],
            asset.data.into_owned(),
        )
            .into_response();
    }

    // SPA fallback to `index.html` for non-API routes
    if !requested.starts_with("api/") {
        if let Some(index) = EmbeddedAssets::get("index.html") {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string())],
                index.data.into_owned(),
            )
                .into_response();
        }
    }

    (StatusCode::NOT_FOUND, "404 Not Found").into_response()
}

// ============================================================================
// 1. Auth Endpoints
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub username: String,
    pub role: Role,
    pub expires_at: usize,
}

async fn login_handler(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    let username = payload.username.trim().to_string();
    if username.is_empty() || payload.password.is_empty() {
        return Err(ApiError::bad_request("Username and password are required"));
    }

    let user = state
        .db
        .verify_user_credentials(username.clone(), payload.password)
        .await?
        .ok_or_else(|| ApiError::unauthorized("Invalid username or password"))?;

    let now = Utc::now();
    let exp = (now + Duration::hours(24)).timestamp() as usize;
    let iat = now.timestamp() as usize;

    let claims = Claims {
        sub: user.username.clone(),
        uid: user.id,
        role: user.role,
        exp,
        iat,
    };

    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(&state.jwt_secret),
    )
    .map_err(|e| ApiError::internal(format!("Failed signing JWT: {e}")))?;

    let _ = state
        .db
        .record_audit_log(
            &user.username,
            "USER_LOGIN",
            None,
            Some(format!("Logged in with role {}", user.role.as_str())),
        )
        .await;

    Ok(Json(LoginResponse {
        token,
        username: user.username,
        role: user.role,
        expires_at: exp,
    }))
}

async fn me_handler(AuthUser(claims): AuthUser) -> ApiResult<Json<Value>> {
    Ok(Json(json!({
        "id": claims.uid,
        "username": claims.sub,
        "role": claims.role,
        "expires_at": claims.exp
    })))
}

// ============================================================================
// 2. Process Endpoints
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct ProcessCreatePayload {
    #[serde(flatten)]
    pub config: NewProcessConfig,
    #[serde(default)]
    pub start_now: Option<bool>,
}

async fn list_processes_handler(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
) -> ApiResult<Json<Vec<ProcessSnapshot>>> {
    let snapshots = state.pm.list_snapshots().await;
    Ok(Json(snapshots))
}

async fn get_process_handler(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<ProcessSnapshot>> {
    let snap = state.pm.get_snapshot(id).await?;
    Ok(Json(snap))
}

async fn create_process_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(payload): Json<ProcessCreatePayload>,
) -> ApiResult<(StatusCode, Json<ProcessSnapshot>)> {
    claims.require_operator()?;

    if payload.config.name.trim().is_empty() || payload.config.script.trim().is_empty() {
        return Err(ApiError::bad_request(
            "Process 'name' and 'script' must not be empty",
        ));
    }

    let start_immediately = payload.start_now.unwrap_or(payload.config.auto_start);
    let proc_name = payload.config.name.clone();
    let script = payload.config.script.clone();

    let snapshot = state
        .pm
        .create_process(payload.config, start_immediately)
        .await
        .map_err(map_pm_error)?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "PROCESS_CREATE",
            Some(proc_name),
            Some(format!(
                "Created process (script='{}', started={})",
                script, start_immediately
            )),
        )
        .await;

    Ok((StatusCode::CREATED, Json(snapshot)))
}

async fn update_process_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
    Json(config): Json<NewProcessConfig>,
) -> ApiResult<Json<ProcessSnapshot>> {
    claims.require_operator()?;

    if config.name.trim().is_empty() || config.script.trim().is_empty() {
        return Err(ApiError::bad_request(
            "Process 'name' and 'script' must not be empty",
        ));
    }

    let snapshot = state
        .pm
        .update_process(id, config)
        .await
        .map_err(map_pm_error)?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "PROCESS_UPDATE",
            Some(snapshot.name.clone()),
            Some(format!("Updated process configuration (ID {id})")),
        )
        .await;

    Ok(Json(snapshot))
}

async fn delete_process_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<Value>> {
    claims.require_operator()?;

    let existing = state.pm.get_snapshot(id).await?;
    state.pm.delete_process(id).await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "PROCESS_DELETE",
            Some(existing.name.clone()),
            Some(format!("Deleted process ID {id}")),
        )
        .await;

    Ok(Json(json!({ "deleted": true, "id": id, "name": existing.name })))
}

async fn start_process_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<ProcessSnapshot>> {
    claims.require_operator()?;

    let snap = state.pm.start_process(id).await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "PROCESS_START",
            Some(snap.name.clone()),
            Some(format!("Started process (PID: {:?})", snap.pid)),
        )
        .await;

    Ok(Json(snap))
}

async fn stop_process_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<ProcessSnapshot>> {
    claims.require_operator()?;

    let snap = state.pm.stop_process(id).await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "PROCESS_STOP",
            Some(snap.name.clone()),
            Some("Stopped process and terminated Job Object tree".to_string()),
        )
        .await;

    Ok(Json(snap))
}

async fn restart_process_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<ProcessSnapshot>> {
    claims.require_operator()?;

    let snap = state.pm.restart_process(id).await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "PROCESS_RESTART",
            Some(snap.name.clone()),
            Some(format!("Restarted process (new PID: {:?})", snap.pid)),
        )
        .await;

    Ok(Json(snap))
}

#[derive(Debug, Deserialize)]
struct LogHistoryQuery {
    lines: Option<usize>,
}

async fn process_logs_history_handler(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
    Query(query): Query<LogHistoryQuery>,
) -> ApiResult<Json<Value>> {
    let max_lines = query.lines.unwrap_or(500).clamp(1, 5000);
    let snap = state.pm.get_snapshot(id).await?;
    let lines = state.pm.read_recent_logs(id, max_lines).await?;

    Ok(Json(json!({
        "process_id": id,
        "process_name": snap.name,
        "count": lines.len(),
        "lines": lines
    })))
}

async fn process_logs_stream_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Response> {
    let rx = state.pm.subscribe_logs(id).await?;
    Ok(ws.on_upgrade(move |socket| handle_log_websocket(socket, rx)))
}

async fn handle_log_websocket(
    mut socket: WebSocket,
    mut rx: tokio::sync::broadcast::Receiver<crate::process::LogEvent>,
) {
    loop {
        tokio::select! {
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(event) => {
                        if let Ok(payload) = serde_json::to_string(&event) {
                            if socket.send(Message::Text(payload)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let notice = json!({
                            "stream": "system",
                            "line": format!("[WinPM] Log stream lagged; skipped {skipped} lines")
                        }).to_string();
                        if socket.send(Message::Text(notice)).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn map_pm_error(err: anyhow::Error) -> ApiError {
    let text = err.to_string();
    if text.contains("UNIQUE constraint failed") {
        ApiError::conflict(format!("A process with that name already exists: {text}"))
    } else if text.contains("not found") {
        ApiError::not_found(text)
    } else {
        ApiError::internal(text)
    }
}

// ============================================================================
// 3. Runtime & NVM Scanner Endpoints
// ============================================================================

async fn list_runtimes_handler(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
) -> ApiResult<Json<Vec<Runtime>>> {
    let runtimes = state.db.list_runtimes().await?;
    Ok(Json(runtimes))
}

async fn create_runtime_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(input): Json<NewRuntime>,
) -> ApiResult<(StatusCode, Json<Runtime>)> {
    claims.require_operator()?;

    let name = input.name.trim().to_string();
    let path = input.path.trim().to_string();
    if name.is_empty() || path.is_empty() {
        return Err(ApiError::bad_request(
            "Runtime 'name' and 'path' are required",
        ));
    }

    let created = state
        .db
        .create_runtime(NewRuntime { name, path })
        .await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "RUNTIME_CREATE",
            None,
            Some(format!("Registered runtime '{}' -> '{}'", created.name, created.path)),
        )
        .await;

    Ok((StatusCode::CREATED, Json(created)))
}

async fn delete_runtime_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<Value>> {
    claims.require_operator()?;

    let existing = state
        .db
        .get_runtime_by_id(id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("Runtime ID {id} not found")))?;

    state.db.delete_runtime(id).await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "RUNTIME_DELETE",
            None,
            Some(format!("Removed runtime '{}' ({})", existing.name, existing.path)),
        )
        .await;

    Ok(Json(json!({ "deleted": true, "id": id, "name": existing.name })))
}

#[derive(Debug, Default, Deserialize)]
pub struct ScanNvmRequest {
    pub base_path: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ScanNvmResponse {
    pub scanned_roots: Vec<String>,
    pub discovered: usize,
    pub added: Vec<Runtime>,
    pub skipped_existing: usize,
}

async fn scan_nvm_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    payload: Option<Json<ScanNvmRequest>>,
) -> ApiResult<Json<ScanNvmResponse>> {
    claims.require_operator()?;

    let custom_base = payload
        .and_then(|Json(req)| req.base_path)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let (scanned_roots, found_nodes) =
        tokio::task::spawn_blocking(move || discover_nvm_node_binaries(custom_base))
            .await
            .map_err(|e| ApiError::internal(format!("NVM scan worker failed: {e}")))?;

    let existing_runtimes = state.db.list_runtimes().await?;
    let existing_paths: std::collections::HashSet<String> = existing_runtimes
        .iter()
        .map(|r| r.path.to_ascii_lowercase())
        .collect();
    let mut existing_names: std::collections::HashSet<String> = existing_runtimes
        .iter()
        .map(|r| r.name.to_ascii_lowercase())
        .collect();

    let discovered = found_nodes.len();
    let mut added = Vec::new();
    let mut skipped_existing = 0usize;

    for (base_name, exe_path) in found_nodes {
        let exe_str = exe_path.to_string_lossy().to_string();
        if existing_paths.contains(&exe_str.to_ascii_lowercase()) {
            skipped_existing += 1;
            continue;
        }

        // Disambiguate duplicate version names across multiple Windows user profiles
        let mut candidate_name = base_name.clone();
        let mut suffix = 2;
        while existing_names.contains(&candidate_name.to_ascii_lowercase()) {
            candidate_name = format!("{base_name}-{suffix}");
            suffix += 1;
        }

        match state
            .db
            .create_runtime(NewRuntime {
                name: candidate_name.clone(),
                path: exe_str,
            })
            .await
        {
            Ok(rt) => {
                existing_names.insert(candidate_name.to_ascii_lowercase());
                added.push(rt);
            }
            Err(err) => {
                warn!("Skipping discovered Node runtime '{candidate_name}': {err}");
                skipped_existing += 1;
            }
        }
    }

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "RUNTIME_SCAN_NVM",
            None,
            Some(format!(
                "Scanned {} roots; discovered {}, added {}",
                scanned_roots.len(),
                discovered,
                added.len()
            )),
        )
        .await;

    info!(
        "NVM scan completed by '{}': discovered={}, added={}",
        claims.sub,
        discovered,
        added.len()
    );

    Ok(Json(ScanNvmResponse {
        scanned_roots,
        discovered,
        added,
        skipped_existing,
    }))
}

/// Scans `base_path` (if provided) or defaults to `C:\Users\*\AppData\Local\nvm`,
/// `C:\Users\*\AppData\Roaming\nvm`, `C:\nvm4w\nodejs`, and `%NVM_HOME%` for `node.exe`.
fn discover_nvm_node_binaries(custom_base: Option<String>) -> (Vec<String>, Vec<(String, PathBuf)>) {
    let mut candidate_roots: Vec<PathBuf> = Vec::new();

    if let Some(custom) = custom_base {
        candidate_roots.push(PathBuf::from(custom));
    } else {
        // 1. C:\Users\*\AppData\Local\nvm (and Roaming\nvm for nvm-windows standard setups)
        let users_dir = Path::new(r"C:\Users");
        if let Ok(entries) = fs::read_dir(users_dir) {
            for entry in entries.flatten() {
                let user_path = entry.path();
                if user_path.is_dir() {
                    let local_nvm = user_path.join(r"AppData\Local\nvm");
                    if local_nvm.exists() {
                        candidate_roots.push(local_nvm);
                    }
                    let roaming_nvm = user_path.join(r"AppData\Roaming\nvm");
                    if roaming_nvm.exists() {
                        candidate_roots.push(roaming_nvm);
                    }
                }
            }
        }

        // 2. C:\nvm4w\nodejs
        let nvm4w = PathBuf::from(r"C:\nvm4w\nodejs");
        if nvm4w.exists() {
            candidate_roots.push(nvm4w);
        }

        // 3. Optional %NVM_HOME% environment variable if present on host
        if let Ok(nvm_home) = std::env::var("NVM_HOME") {
            let p = PathBuf::from(nvm_home);
            if p.exists() && !candidate_roots.contains(&p) {
                candidate_roots.push(p);
            }
        }
    }

    let mut scanned_roots = Vec::new();
    let mut discovered: Vec<(String, PathBuf)> = Vec::new();

    for root in candidate_roots {
        if !root.exists() {
            continue;
        }
        scanned_roots.push(root.to_string_lossy().to_string());

        // Check direct `<root>\node.exe` (e.g., `C:\nvm4w\nodejs\node.exe` active symlink)
        let direct_node = root.join("node.exe");
        if direct_node.is_file() {
            let label = infer_node_runtime_name(&root, "nvm4w-active");
            discovered.push((label, direct_node));
        }

        // Check version subdirectories `<root>\v20.11.1\node.exe`
        if let Ok(children) = fs::read_dir(&root) {
            for child in children.flatten() {
                let dir_path = child.path();
                if dir_path.is_dir() {
                    let sub_node = dir_path.join("node.exe");
                    if sub_node.is_file() {
                        let folder_name = dir_path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "unknown".to_string());
                        let label = format!("node-{}", folder_name.trim_start_matches('v'));
                        discovered.push((label, sub_node));
                    }
                }
            }
        }
    }

    (scanned_roots, discovered)
}

fn infer_node_runtime_name(dir: &Path, fallback: &str) -> String {
    if let Some(folder) = dir.file_name().map(|s| s.to_string_lossy().to_string()) {
        let trimmed = folder.trim_start_matches('v');
        if trimmed.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            return format!("node-{trimmed}");
        }
    }
    format!("node-{fallback}")
}

// ============================================================================
// 4. Ecosystem JSON Import / Export (WinPM + PM2 `ecosystem.config.json`)
// ============================================================================

#[derive(Debug, Serialize)]
pub struct EcosystemExport {
    pub version: &'static str,
    pub exported_at: String,
    pub apps: Vec<EcosystemAppExport>,
}

#[derive(Debug, Serialize)]
pub struct EcosystemAppExport {
    pub name: String,
    pub script: String,
    pub args: Vec<String>,
    /// Included for PM2 compatibility (`cwd`) alongside `working_dir`
    pub cwd: String,
    pub working_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    /// Included for PM2 compatibility (`env`) alongside `env_vars`
    pub env: HashMap<String, String>,
    pub env_vars: HashMap<String, String>,
    pub auto_start: bool,
    pub autorestart: bool,
    pub restart_delay: i64,
    pub max_restarts: i64,
    pub log_timestamps: bool,
}

async fn export_ecosystem_handler(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
) -> ApiResult<Json<EcosystemExport>> {
    let processes = state.db.list_processes().await?;
    let apps = processes
        .into_iter()
        .map(|p| EcosystemAppExport {
            name: p.name,
            script: p.script,
            args: p.args,
            cwd: p.working_dir.clone(),
            working_dir: p.working_dir,
            interpreter: p.interpreter,
            env: p.env_vars.clone(),
            env_vars: p.env_vars,
            auto_start: p.auto_start,
            autorestart: p.auto_restart,
            restart_delay: p.restart_delay_ms,
            max_restarts: p.max_restarts,
            log_timestamps: p.log_timestamps,
        })
        .collect();

    Ok(Json(EcosystemExport {
        version: "1.0",
        exported_at: Utc::now().to_rfc3339(),
        apps,
    }))
}

/// Flexible arguments parser accepting `"--port 3000"` OR `["--port", "3000"]`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FlexibleArgs {
    List(Vec<String>),
    Single(String),
}

impl Default for FlexibleArgs {
    fn default() -> Self {
        FlexibleArgs::List(Vec::new())
    }
}

impl FlexibleArgs {
    fn into_vec(self) -> Vec<String> {
        match self {
            FlexibleArgs::List(v) => v,
            FlexibleArgs::Single(s) => {
                if s.trim().is_empty() {
                    Vec::new()
                } else {
                    s.split_whitespace().map(String::from).collect()
                }
            }
        }
    }
}

/// Flexible representation supporting both WinPM exports and standard PM2 `ecosystem.config.json`.
#[derive(Debug, Deserialize)]
struct FlexibleAppEntry {
    name: String,
    script: String,
    #[serde(default)]
    args: FlexibleArgs,
    /// PM2 uses `cwd`, WinPM uses `working_dir`
    cwd: Option<String>,
    working_dir: Option<String>,
    interpreter: Option<String>,
    /// PM2 uses `env` (values can be strings, numbers, or booleans)
    #[serde(default)]
    env: HashMap<String, Value>,
    #[serde(default)]
    env_vars: HashMap<String, Value>,
    auto_start: Option<bool>,
    auto_restart: Option<bool>,
    autorestart: Option<bool>,
    restart_delay_ms: Option<i64>,
    restart_delay: Option<i64>,
    max_restarts: Option<i64>,
    log_timestamps: Option<bool>,
    time: Option<bool>,
}

impl FlexibleAppEntry {
    fn into_new_process_config(self) -> NewProcessConfig {
        let working_dir = self
            .working_dir
            .or(self.cwd)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| r"C:\".to_string());

        // Normalize PM2 `"none"` interpreter sentinel to `None`
        let interpreter = self.interpreter.and_then(|interp| {
            let trimmed = interp.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(trimmed.to_string())
            }
        });

        let mut merged_env = HashMap::new();
        for (k, v) in self.env.into_iter().chain(self.env_vars.into_iter()) {
            let val_str = match v {
                Value::String(s) => s,
                Value::Null => continue,
                other => other.to_string(),
            };
            merged_env.insert(k, val_str);
        }

        NewProcessConfig {
            name: self.name.trim().to_string(),
            interpreter,
            script: self.script.trim().to_string(),
            args: self.args.into_vec(),
            working_dir,
            env_vars: merged_env,
            auto_start: self.auto_start.unwrap_or(true),
            auto_restart: self.auto_restart.or(self.autorestart).unwrap_or(true),
            restart_delay_ms: self.restart_delay_ms.or(self.restart_delay).unwrap_or(2000),
            max_restarts: self.max_restarts.unwrap_or(10),
            log_timestamps: self.log_timestamps.or(self.time).unwrap_or(true),
        }
    }
}

/// Accepts `{ "apps": [...] }`, `{ "processes": [...] }`, `[...]`, or a single app JSON object.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FlexibleEcosystemPayload {
    WithApps {
        apps: Vec<FlexibleAppEntry>,
        #[serde(default)]
        overwrite: bool,
        #[serde(default)]
        start_imported: bool,
    },
    WithProcesses {
        processes: Vec<FlexibleAppEntry>,
        #[serde(default)]
        overwrite: bool,
        #[serde(default)]
        start_imported: bool,
    },
    Array(Vec<FlexibleAppEntry>),
    Single(FlexibleAppEntry),
}

async fn import_ecosystem_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(raw_payload): Json<Value>,
) -> ApiResult<Json<Value>> {
    claims.require_operator()?;

    let parsed: FlexibleEcosystemPayload = serde_json::from_value(raw_payload).map_err(|e| {
        ApiError::bad_request(format!(
            "Invalid ecosystem JSON (expected PM2 'apps' array or WinPM export format): {e}"
        ))
    })?;

    let (entries, overwrite, start_imported) = match parsed {
        FlexibleEcosystemPayload::WithApps {
            apps,
            overwrite,
            start_imported,
        } => (apps, overwrite, start_imported),
        FlexibleEcosystemPayload::WithProcesses {
            processes,
            overwrite,
            start_imported,
        } => (processes, overwrite, start_imported),
        FlexibleEcosystemPayload::Array(arr) => (arr, false, false),
        FlexibleEcosystemPayload::Single(single) => (vec![single], false, false),
    };

    let mut created_names = Vec::new();
    let mut updated_names = Vec::new();
    let mut skipped_names = Vec::new();

    for entry in entries {
        let cfg = entry.into_new_process_config();
        if cfg.name.is_empty() || cfg.script.is_empty() {
            continue;
        }

        if let Some(existing) = state.db.get_process_by_name(cfg.name.clone()).await? {
            if overwrite {
                let snap = state.pm.update_process(existing.id, cfg).await?;
                if start_imported {
                    let _ = state.pm.start_process(existing.id).await;
                }
                updated_names.push(snap.name);
            } else {
                skipped_names.push(cfg.name);
            }
        } else {
            let name = cfg.name.clone();
            state.pm.create_process(cfg, start_imported).await?;
            created_names.push(name);
        }
    }

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "ECOSYSTEM_IMPORT",
            None,
            Some(format!(
                "Imported ecosystem: created={}, updated={}, skipped={}",
                created_names.len(),
                updated_names.len(),
                skipped_names.len()
            )),
        )
        .await;

    Ok(Json(json!({
        "created": created_names,
        "updated": updated_names,
        "skipped": skipped_names
    })))
}

// ============================================================================
// 5. User Management (Admin Only) & Audit Logs
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub role: Role,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserRequest {
    pub password: Option<String>,
    pub role: Option<Role>,
}

async fn list_users_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
) -> ApiResult<Json<Vec<User>>> {
    claims.require_admin()?;
    let users = state.db.list_users().await?;
    Ok(Json(users))
}

async fn create_user_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<User>)> {
    claims.require_admin()?;

    let username = req.username.trim().to_string();
    if username.is_empty() || req.password.len() < 6 {
        return Err(ApiError::bad_request(
            "Username cannot be empty and password must be at least 6 characters",
        ));
    }

    let created = state
        .db
        .create_user(username.clone(), req.password, req.role)
        .await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "USER_CREATE",
            None,
            Some(format!(
                "Created user '{}' with role {}",
                created.username,
                created.role.as_str()
            )),
        )
        .await;

    Ok((StatusCode::CREATED, Json(created)))
}

async fn update_user_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<User>> {
    claims.require_admin()?;

    let target = state
        .db
        .get_user_by_id(id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("User ID {id} not found")))?;

    let mut changes = Vec::new();

    if let Some(new_role) = req.role {
        // Prevent locking out the last remaining Admin
        if target.role == Role::Admin && new_role != Role::Admin {
            let admin_count = state
                .db
                .list_users()
                .await?
                .iter()
                .filter(|u| u.role == Role::Admin)
                .count();
            if admin_count <= 1 {
                return Err(ApiError::bad_request(
                    "Cannot demote the last remaining Admin user",
                ));
            }
        }
        state.db.update_user_role(id, new_role).await?;
        changes.push(format!("role={}", new_role.as_str()));
    }

    if let Some(new_pass) = req.password {
        if !new_pass.trim().is_empty() {
            if new_pass.len() < 6 {
                return Err(ApiError::bad_request(
                    "Password must be at least 6 characters",
                ));
            }
            state.db.update_user_password(id, new_pass).await?;
            changes.push("password_updated".to_string());
        }
    }

    let updated = state
        .db
        .get_user_by_id(id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("User ID {id} not found")))?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "USER_UPDATE",
            None,
            Some(format!(
                "Updated user '{}' ({})",
                updated.username,
                changes.join(", ")
            )),
        )
        .await;

    Ok(Json(updated))
}

async fn delete_user_handler(
    State(state): State<AppState>,
    AuthUser(claims): AuthUser,
    AxumPath(id): AxumPath<i64>,
) -> ApiResult<Json<Value>> {
    claims.require_admin()?;

    if claims.uid == id {
        return Err(ApiError::bad_request(
            "You cannot delete your own currently authenticated account",
        ));
    }

    let target = state
        .db
        .get_user_by_id(id)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("User ID {id} not found")))?;

    if target.role == Role::Admin {
        let admin_count = state
            .db
            .list_users()
            .await?
            .iter()
            .filter(|u| u.role == Role::Admin)
            .count();
        if admin_count <= 1 {
            return Err(ApiError::bad_request(
                "Cannot delete the last remaining Admin user",
            ));
        }
    }

    state.db.delete_user(id).await?;

    let _ = state
        .db
        .record_audit_log(
            &claims.sub,
            "USER_DELETE",
            None,
            Some(format!("Deleted user '{}'", target.username)),
        )
        .await;

    Ok(Json(json!({ "deleted": true, "id": id, "username": target.username })))
}

#[derive(Debug, Deserialize)]
struct AuditLogQuery {
    limit: Option<i64>,
    offset: Option<i64>,
    process: Option<String>,
}

async fn list_audit_logs_handler(
    State(state): State<AppState>,
    AuthUser(_claims): AuthUser,
    Query(query): Query<AuditLogQuery>,
) -> ApiResult<Json<Vec<AuditLog>>> {
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let offset = query.offset.unwrap_or(0).max(0);

    let logs = if let Some(proc_name) = query.process.filter(|s| !s.trim().is_empty()) {
        state
            .db
            .list_audit_logs_for_process(proc_name, limit)
            .await?
    } else {
        state.db.list_audit_logs(limit, offset).await?
    };

    Ok(Json(logs))
}
