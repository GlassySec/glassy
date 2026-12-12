//! Local HTTP server: the authenticated JSON API and the embedded web UI.
//!
//! Security model (see `docs/plan.md`, "Server security"):
//! - Binds to `127.0.0.1` only.
//! - A random per-launch token is exchanged at `/auth?t=…` for an `HttpOnly;
//!   SameSite=Strict` cookie, then the browser is redirected so the token
//!   leaves the address bar. Everything else requires the cookie.
//! - `Host` must be `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding).
//!   A present `Origin` must be this server, and `Sec-Fetch-Site: cross-site`
//!   is refused (cross-site requests).
//! - Strict CSP and related headers on every response. Transcript content is
//!   hostile; the UI never renders raw HTML.
#![forbid(unsafe_code)]

pub mod alerts;
mod approvals;
mod assets;
pub mod export;
pub mod otlp;
mod simulate;
pub mod team;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use helmlock_store::{Backend, ReadStore, SqliteBackend};
use serde::Deserialize;
use serde_json::json;

/// Version prefix of the JSON API (`/api/v1/...`).
pub const API_VERSION: &str = "v1";

/// Content-Security-Policy for every response.
pub const CSP: &str = "default-src 'self'; img-src 'self' data:; connect-src 'self'; \
    script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; \
    frame-ancestors 'none'; form-action 'self'";

const MAX_SESSIONS_PAGE: i64 = 10_000;
const MAX_EVENTS_PAGE: i64 = 50_000;

struct Inner {
    backend: Arc<dyn Backend>,
    token: String,
    cookie_name: String,
    cookie_value: String,
    port: u16,
    /// The local data directory (approvals live there); `None` on the team
    /// server.
    data_root: Option<PathBuf>,
    /// Per-launch token the Approvals page sends back when answering.
    csrf: String,
    /// When each approval request was first shown (time-to-answer checks).
    shown: std::sync::Mutex<std::collections::HashMap<String, i64>>,
}

/// Shared server state. Cheap to clone.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    /// `token` is what the login URL carries; the cookie value is a separate
    /// random secret, so the two can't be confused.
    /// State backed by the local SQLite database at `db_path`.
    pub fn new(db_path: impl Into<PathBuf>, token: String, port: u16) -> std::io::Result<Self> {
        let path: PathBuf = db_path.into();
        let mut state = Self::with_backend(Arc::new(SqliteBackend::new(&path)), token, port)?;
        if let Some(inner) = Arc::get_mut(&mut state.0) {
            inner.data_root = path.parent().map(Path::to_path_buf);
        }
        Ok(state)
    }

    /// State backed by any storage backend (`docs/storage.md`).
    pub fn with_backend(
        backend: Arc<dyn Backend>,
        token: String,
        port: u16,
    ) -> std::io::Result<Self> {
        Ok(Self(Arc::new(Inner {
            backend,
            token,
            cookie_name: format!("helmlock_{port}"),
            cookie_value: random_hex(32)?,
            port,
            data_root: None,
            csrf: random_hex(32)?,
            shown: std::sync::Mutex::new(std::collections::HashMap::new()),
        })))
    }

    pub fn token(&self) -> &str {
        &self.0.token
    }
}

/// The storage one request reads. Team mode (`team`) puts one in the
/// request's extensions, scoped to the signed-in user and organization;
/// otherwise the server's own backend is used.
#[derive(Clone)]
pub struct RequestBackend(pub Arc<dyn Backend>);

/// Extractor for a request's backend (see [`RequestBackend`]).
struct Src(Arc<dyn Backend>);

impl axum::extract::FromRequestParts<AppState> for Src {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(Src(parts
            .extensions
            .get::<RequestBackend>()
            .map_or_else(|| state.0.backend.clone(), |b| b.0.clone())))
    }
}

/// A backend that refuses every read: the server-wide backend in team mode,
/// so a request that wasn't given a scoped reader sees nothing.
#[derive(Debug)]
pub struct NoAccess;

impl Backend for NoAccess {
    fn kind(&self) -> &'static str {
        "none"
    }
    fn reader(&self) -> Result<Box<dyn ReadStore>, helmlock_store::Error> {
        Err(helmlock_store::Error::Db("no organization selected".into()))
    }
}

/// 2×`bytes` hex characters from the OS CSPRNG.
pub fn random_hex(bytes: usize) -> std::io::Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(hex::encode(buf))
}

/// Constant-time string equality (for secrets).
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The full application, for serving and for tests.
pub fn router(state: AppState) -> Router {
    api_routes()
        .route("/auth", get(auth))
        .fallback(get(assets::serve))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .with_state(state)
}

/// The read API (`/api/v1/…`), shared by local and team mode. Handlers read
/// through the request's [`RequestBackend`] when one is set.
pub fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/meta", get(meta))
        .route("/api/v1/sessions", get(sessions))
        .route("/api/v1/sessions/{id}", get(session))
        .route("/api/v1/sessions/{id}/events", get(events))
        .route("/api/v1/sessions/{id}/decisions", get(session_decisions))
        .route("/api/v1/integrity", get(integrity))
        .route("/api/v1/sessions/{id}/export", get(export_session))
        .route("/api/v1/events/{id}/chain", get(event_chain))
        .route("/api/v1/search", get(search))
        .route("/api/v1/risks", get(risks))
        .route("/api/v1/risks/summary", get(risk_summary))
        .route("/api/v1/controls", get(controls))
        .route("/api/v1/overview", get(overview))
        .route("/api/v1/verify", get(verify))
        .route("/api/v1/inventory", get(inventory))
        .route("/api/v1/files", get(files))
        .route("/api/v1/files/touches", get(file_touches))
        .route("/api/v1/stream", get(stream))
        .route("/api/v1/approvals", get(approvals::list))
        .route("/api/v1/simulate", get(simulate::rule))
        .route(
            "/api/v1/approvals/{id}",
            axum::routing::post(approvals::answer),
        )
        .route("/api/{*rest}", get(api_not_found))
}

fn security_headers(h: &mut HeaderMap) {
    let set = |h: &mut HeaderMap, k: header::HeaderName, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, header::CONTENT_SECURITY_POLICY, CSP);
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(h, header::REFERRER_POLICY, "no-referrer");
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, header::CACHE_CONTROL, "no-store");
    }
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

fn host_ok(headers: &HeaderMap, port: u16) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    host == format!("127.0.0.1:{port}") || host == format!("localhost:{port}")
}

fn origin_ok(headers: &HeaderMap, port: u16) -> bool {
    match headers.get(header::ORIGIN).map(|o| o.to_str()) {
        None => true,
        Some(Ok(o)) => {
            o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
        }
        Some(Err(_)) => false,
    }
}

fn has_session_cookie(headers: &HeaderMap, name: &str, value: &str) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .any(|(k, v)| k == name && ct_eq(v, value))
}

/// The one state-changing request the local server accepts (C3b): a POST
/// answering an approval, with a present same-origin `Origin` and the
/// per-launch CSRF token. The cookie is still checked by the guard.
fn answer_ok(req: &Request, s: &Inner) -> bool {
    let h = req.headers();
    *req.method() == Method::POST
        && s.data_root.is_some()
        && req.uri().path().starts_with("/api/v1/approvals/")
        && h.contains_key(header::ORIGIN)
        && origin_ok(h, s.port)
        && h.get("x-helmlock-csrf")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| ct_eq(v, &s.csrf))
}

/// Host/Origin/fetch-site checks, authentication, and security headers.
async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let s = &state.0;
    let headers = req.headers();
    let mut resp = if !host_ok(headers, s.port) {
        plain(
            StatusCode::FORBIDDEN,
            "Forbidden: unexpected Host header.\n",
        )
    } else if !origin_ok(headers, s.port)
        || headers
            .get("sec-fetch-site")
            .is_some_and(|v| v.as_bytes() == b"cross-site")
    {
        plain(StatusCode::FORBIDDEN, "Forbidden: cross-site request.\n")
    } else if !matches!(*req.method(), Method::GET | Method::HEAD) && !answer_ok(&req, s) {
        plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed.\n")
    } else if req.uri().path() == "/auth"
        || has_session_cookie(headers, &s.cookie_name, &s.cookie_value)
    {
        next.run(req).await
    } else if req.uri().path().starts_with("/api/") {
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "unauthorized" })),
        )
            .into_response()
    } else {
        assets::unauthorized_page()
    };
    security_headers(resp.headers_mut());
    resp
}

#[derive(Deserialize)]
struct AuthQuery {
    t: Option<String>,
}

async fn auth(State(state): State<AppState>, Query(q): Query<AuthQuery>) -> Response {
    let s = &state.0;
    if !q.t.as_deref().is_some_and(|t| ct_eq(t, &s.token)) {
        return assets::unauthorized_page();
    }
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/",
        s.cookie_name, s.cookie_value
    );
    let mut resp = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

async fn meta() -> Response {
    axum::Json(json!({
        "name": helmlock_core::product::NAME,
        "version": helmlock_core::product::VERSION,
        "api": API_VERSION,
    }))
    .into_response()
}

async fn api_not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({ "error": "not found" })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct Page {
    limit: Option<i64>,
    offset: Option<i64>,
}

impl Page {
    fn clamp(&self, default: i64, max: i64) -> (i64, i64) {
        (
            self.limit.unwrap_or(default).clamp(1, max),
            self.offset.unwrap_or(0).max(0),
        )
    }
}

/// Run a read query on a fresh read-only connection off the async runtime.
async fn with_db<T, F>(backend: Arc<dyn Backend>, f: F) -> Response
where
    T: serde::Serialize + Send + 'static,
    F: FnOnce(&dyn ReadStore) -> Result<Option<T>, helmlock_store::Error> + Send + 'static,
{
    let result = tokio::task::spawn_blocking(move || {
        let reader = backend.reader()?;
        f(reader.as_ref())
    })
    .await;
    match result {
        Ok(Ok(Some(v))) => axum::Json(v).into_response(),
        Ok(Ok(None)) => api_not_found().await,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "API query failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({ "error": "database error" })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "API task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn sessions(Src(backend): Src, Query(p): Query<Page>) -> Response {
    let (limit, offset) = p.clamp(1_000, MAX_SESSIONS_PAGE);
    with_db(backend, move |s| {
        Ok(Some(json!({ "sessions": s.list_sessions(limit, offset)? })))
    })
    .await
}

async fn session(Src(backend): Src, UrlPath(id): UrlPath<String>) -> Response {
    with_db(backend, move |s| s.get_session(&id)).await
}

async fn events(
    Src(backend): Src,
    UrlPath(id): UrlPath<String>,
    Query(p): Query<Page>,
) -> Response {
    let (limit, offset) = p.clamp(10_000, MAX_EVENTS_PAGE);
    with_db(backend, move |s| s.session_events(&id, limit, offset)).await
}

/// helmlock's decisions about a session's actions (blocked, asked and how it
/// ended, warned, guided, paused) and the session's integrity events.
async fn session_decisions(Src(backend): Src, UrlPath(id): UrlPath<String>) -> Response {
    with_db(backend, move |s| {
        if s.get_session(&id)?.is_none() {
            return Ok(None);
        }
        s.session_decisions(&id).map(Some)
    })
    .await
}

/// The most recent integrity events (pauses, removed hooks, policy
/// fallbacks, …), newest first.
async fn integrity(Src(backend): Src, Query(p): Query<Page>) -> Response {
    let (limit, _) = p.clamp(20, 200);
    with_db(backend, move |s| s.recent_integrity(limit).map(Some)).await
}

/// A running server.
pub struct Running {
    pub addr: SocketAddr,
    token: String,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Running {
    /// The one-time login URL to open in a browser.
    pub fn login_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/auth?t={}",
            self.addr.port(),
            self.token
        )
    }

    /// Stop serving and wait for the server thread.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Bind `127.0.0.1:<port>` (0 = any free port) and serve the database at
/// `db_path` on a background thread.
pub fn start(db_path: &Path, port: u16) -> std::io::Result<Running> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let token = random_hex(32)?;
    let state = AppState::new(db_path, token.clone(), addr.port())?;
    let app = router(state);
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time() // SSE polling and keep-alives
        .build()?;
    let thread = std::thread::Builder::new()
        .name("helmlock-server".into())
        .spawn(move || {
            rt.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(l) => l,
                    Err(e) => {
                        tracing::error!(error = %e, "server listener failed");
                        return;
                    }
                };
                let serve = axum::serve(listener, app).with_graceful_shutdown(async {
                    let _ = rx.await;
                });
                if let Err(e) = serve.await {
                    tracing::error!(error = %e, "server stopped");
                }
            });
        })?;
    Ok(Running {
        addr,
        token,
        shutdown: Some(tx),
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; helmlock_1=secret; b=2"),
        );
        assert!(has_session_cookie(&h, "helmlock_1", "secret"));
        assert!(!has_session_cookie(&h, "helmlock_1", "secreT"));
        assert!(!has_session_cookie(&h, "helmlock_2", "secret"));
    }

    #[test]
    fn tokens_are_random_and_long() -> std::io::Result<()> {
        let (a, b) = (random_hex(32)?, random_hex(32)?);
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        Ok(())
    }
}

#[derive(Deserialize)]
struct SearchParams {
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn search(Src(backend): Src, Query(p): Query<SearchParams>) -> Response {
    let parsed = match helmlock_store::search::parse(p.q.as_deref().unwrap_or("")) {
        Ok(q) => q,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, axum::Json(json!({ "error": e.0 }))).into_response();
        }
    };
    let limit = p.limit.unwrap_or(100).clamp(1, 1000);
    let offset = p.offset.unwrap_or(0).max(0);
    with_db(backend, move |s| {
        Ok(Some(s.search(&parsed, limit, offset)?))
    })
    .await
}

#[derive(Deserialize)]
struct RiskParams {
    rule: Option<String>,
    min: Option<String>,
    control: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

fn severity_param(v: Option<&str>) -> Option<helmlock_core::Severity> {
    use helmlock_core::Severity as S;
    Some(match v? {
        "info" => S::Info,
        "low" => S::Low,
        "medium" => S::Medium,
        "high" => S::High,
        "critical" => S::Critical,
        _ => return None,
    })
}

async fn risks(Src(backend): Src, Query(p): Query<RiskParams>) -> Response {
    let (limit, offset) = Page {
        limit: p.limit,
        offset: p.offset,
    }
    .clamp(200, 5_000);
    let min = severity_param(p.min.as_deref());
    with_db(backend, move |s| {
        Ok(Some(json!({
            "items": s.risk_feed(p.rule.as_deref().filter(|r| !r.is_empty()),
                min,
                p.control.as_deref().filter(|c| !c.is_empty()),
                limit,
                offset,
            )?
        })))
    })
    .await
}

#[derive(Deserialize)]
struct OverviewParams {
    /// Window in days (default 30; 0 = everything).
    days: Option<i64>,
}

/// The security overview (home screen).
async fn overview(Src(backend): Src, Query(p): Query<OverviewParams>) -> Response {
    let days = p.days.unwrap_or(30).clamp(0, 3650);
    let since = if days == 0 {
        0
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        now - days * 86_400_000
    };
    with_db(backend, move |s| Ok(Some(s.overview(since)?))).await
}

/// Verify the tamper-evident ledger now (read-only; may take a while on
/// large histories). Same checks as `helmlock verify`.
async fn verify(Src(backend): Src) -> Response {
    with_db(backend, |s| {
        let r = s.verify()?;
        Ok(Some(json!({
            "ok": r.problem.is_none(),
            "records": r.records,
            "blobs_checked": r.blobs_checked,
            "blobs_pruned": r.blobs_pruned,
            "checkpoints": r.checkpoints,
            "uncovered": r.uncovered,
            "last_checkpoint_at": r.last_checkpoint.as_ref().map(|c| c.time),
            "problem": r.problem.as_ref().map(|p| p.to_string()),
        })))
    })
    .await
}

/// The causal chain of one event: what led to it.
async fn event_chain(Src(backend): Src, UrlPath(id): UrlPath<String>) -> Response {
    with_db(backend, move |s| s.event_chain(&id)).await
}

/// MCP servers and tools the agents used, and changes to them.
async fn inventory(Src(backend): Src) -> Response {
    with_db(backend, |s| Ok(Some(s.inventory()?))).await
}

async fn risk_summary(Src(backend): Src) -> Response {
    with_db(backend, |s| Ok(Some(json!({ "rules": s.risk_summary()? })))).await
}

/// The control catalog with finding counts, and the evidence disclaimer.
async fn controls(Src(backend): Src) -> Response {
    with_db(backend, |s| {
        let counts = s.control_summary()?;
        let frameworks: Vec<serde_json::Value> = helmlock_core::controls::catalog()
            .iter()
            .map(|f| {
                let controls: Vec<serde_json::Value> = f
                    .controls
                    .iter()
                    .map(|c| {
                        let reference = format!("{}:{}", f.id, c.id);
                        let summary = counts.iter().find(|x| x.control == reference);
                        json!({
                            "control": reference,
                            "id": c.id,
                            "title": c.title,
                            "url": c.url,
                            "findings": summary.map_or(0, |x| x.findings),
                            "events": summary.map_or(0, |x| x.events),
                            "rules": summary.map(|x| x.rules.clone()).unwrap_or_default(),
                            "max_severity": summary.map(|x| x.max_severity),
                            "last_ts": summary.map(|x| x.last_ts),
                        })
                    })
                    .collect();
                json!({ "id": f.id, "name": f.name, "url": f.url, "verified": f.verified, "controls": controls })
            })
            .collect();
        let known: std::collections::HashSet<String> = helmlock_core::controls::catalog()
            .iter()
            .flat_map(|f| f.controls.iter().map(move |c| format!("{}:{}", f.id, c.id)))
            .collect();
        let custom: Vec<_> = counts.into_iter().filter(|c| !known.contains(&c.control)).collect();
        Ok(Some(json!({
            "disclaimer": helmlock_core::controls::DISCLAIMER,
            "frameworks": frameworks,
            "custom": custom,
        })))
    })
    .await
}

#[derive(Deserialize)]
struct FilesParams {
    q: Option<String>,
    sort: Option<String>,
    path: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn files(Src(backend): Src, Query(p): Query<FilesParams>) -> Response {
    let (limit, offset) = Page {
        limit: p.limit,
        offset: p.offset,
    }
    .clamp(500, 10_000);
    let recent = p.sort.as_deref() == Some("recent");
    with_db(backend, move |s| {
        Ok(Some(json!({
            "files": s.files(p.q.as_deref().filter(|q| !q.is_empty()), recent, limit, offset)?
        })))
    })
    .await
}

async fn file_touches(Src(backend): Src, Query(p): Query<FilesParams>) -> Response {
    let Some(path) = p.path.filter(|x| !x.is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "path is required" })),
        )
            .into_response();
    };
    let limit = p.limit.unwrap_or(500).clamp(1, 5_000);
    with_db(backend, move |s| {
        Ok(Some(json!({ "touches": s.file_touches(&path, limit)? })))
    })
    .await
}

/// How often the live stream checks for changes.
const STREAM_POLL: std::time::Duration = std::time::Duration::from_secs(1);

/// Server-Sent Events: a `change` event whenever stored data changes (new
/// events, tags or sessions), so the UI can refetch. The importer may run in
/// this process (`helmlock up`) or another one; polling a cheap change token
/// covers both.
async fn stream(Src(backend): Src) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let events =
        futures_util::stream::unfold((backend, None::<String>), |(backend, last)| async move {
            loop {
                let b = backend.clone();
                let token =
                    tokio::task::spawn_blocking(move || b.reader().and_then(|r| r.change_token()))
                        .await
                        .ok()
                        .and_then(Result::ok);
                match token {
                    Some(t) if last.as_deref() != Some(t.as_str()) => {
                        let name = if last.is_none() { "ready" } else { "change" };
                        let ev = Event::default().event(name).data(t.clone());
                        return Some((Ok::<_, std::convert::Infallible>(ev), (backend, Some(t))));
                    }
                    _ => tokio::time::sleep(STREAM_POLL).await,
                }
            }
        });
    let mut resp = Sse::new(events)
        .keep_alive(KeepAlive::default())
        .into_response();
    // Ask proxies (and the Vite dev proxy) not to buffer the stream.
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

#[derive(Deserialize)]
struct ExportParams {
    format: Option<String>,
}

/// Download a redacted export (`format=html|md|json`).
async fn export_session(
    Src(backend): Src,
    UrlPath(id): UrlPath<String>,
    Query(p): Query<ExportParams>,
) -> Response {
    let Some(format) = export::Format::parse(p.format.as_deref().unwrap_or("html")) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "format must be html, md or json" })),
        )
            .into_response();
    };
    let id2 = id.clone();
    let result = tokio::task::spawn_blocking(move || {
        let reader = backend.reader().map_err(export::ExportError::from)?;
        let store = reader.as_ref();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let data = export::load(store, &id2, false, now)?;
        export::render(&data, format)
    })
    .await;
    match result {
        Ok(Ok(body)) => {
            let safe_id: String = id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let disposition = format!(
                "attachment; filename=\"helmlock-{safe_id}.{}\"",
                format.extension()
            );
            let mut resp = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, format.content_type())],
                body,
            )
                .into_response();
            if let Ok(v) = HeaderValue::from_str(&disposition) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
            }
            resp
        }
        Ok(Err(export::ExportError::NotFound(_))) => api_not_found().await,
        Ok(Err(e @ export::ExportError::NoBundle)) => (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "export failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({ "error": "export failed" })),
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "export task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
