//! Team mode (`helmlock server`, V1 B2): the same read API and UI as local
//! mode, for many users and organizations.
//!
//! - Users sign in with a password (`POST /api/v1/login`) and get an
//!   `HttpOnly; SameSite=Strict` cookie (`Secure` behind HTTPS). Only a hash
//!   of its token is stored.
//! - Each request reads through a Postgres reader scoped to the user's
//!   selected organization and role; Postgres enforces visibility
//!   (`migrations-pg/0002_visibility.sql`), so the shared handlers need no
//!   user logic.
//! - Every view and export is written to the organization's append-only
//!   access log, readable by owners and admins.
//! - State-changing requests must be JSON from this server's own origin.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path as UrlPath, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use helmlock_store::blobs::S3Blobs;
use helmlock_store::pg::PostgresBackend;
use helmlock_store::team::{Auth, Control, Role};
use serde::Deserialize;
use serde_json::json;

use crate::{AppState, NoAccess, RequestBackend, api_routes, assets, security_headers};

/// Cookie holding a team login token.
pub const COOKIE: &str = "helmlock_team";
/// How long a login lasts.
pub const LOGIN_TTL: Duration = Duration::from_secs(12 * 3600);
/// Endpoints laptops call without a browser (no cookie, no Origin).
const DEVICE_CLIENT_PATHS: &[&str] = &[
    "/api/v1/device/code",
    "/api/v1/device/token",
    "/api/v1/device/logout",
    "/api/v1/sync",
    "/api/v1/exemptions",
    "/api/v1/device/approvals",
];
/// Device logins that may be started per minute (server-wide).
const MAX_DEVICE_STARTS_PER_MIN: u32 = 60;
/// Failed logins allowed per email per window before refusing.
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Team server settings.
#[derive(Clone)]
pub struct TeamConfig {
    /// libpq-style Postgres connection string.
    pub database_url: String,
    /// The origin browsers use (`https://helmlock.example.com`). State-changing
    /// requests must come from it; `https://` also marks cookies `Secure`.
    pub public_origin: String,
    /// Where blobs live when not in the database (S3-compatible). Each
    /// organization gets its own prefix and key.
    pub blobs: Option<Arc<S3Blobs>>,
    /// Let alert and export destinations be private or loopback addresses
    /// (and plain http). Off by default: it would let an admin make the
    /// server call internal services.
    pub allow_private_destinations: bool,
}

impl std::fmt::Debug for TeamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The database URL may carry a password.
        f.debug_struct("TeamConfig")
            .field("public_origin", &self.public_origin)
            .finish_non_exhaustive()
    }
}

struct TeamInner {
    cfg: TeamConfig,
    control: Arc<Control>,
    auth: Arc<dyn Auth>,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
    device_starts: Mutex<(Instant, u32)>,
}

/// Shared team-mode state.
#[derive(Clone)]
pub struct TeamState(Arc<TeamInner>);

impl TeamState {
    /// Local password accounts from `control`.
    pub fn new(cfg: TeamConfig, control: Arc<Control>) -> Self {
        let auth: Arc<dyn Auth> = control.clone();
        Self::with_auth(cfg, control, auth)
    }

    /// Any [`Auth`] implementation (e.g. SSO, later).
    pub fn with_auth(cfg: TeamConfig, control: Arc<Control>, auth: Arc<dyn Auth>) -> Self {
        Self(Arc::new(TeamInner {
            cfg,
            control,
            auth,
            failures: Mutex::new(HashMap::new()),
            device_starts: Mutex::new((Instant::now(), 0)),
        }))
    }
}

/// The team-mode application.
pub fn router(team: TeamState) -> std::io::Result<Router> {
    // The shared handlers' server-wide backend refuses everything: reads
    // only happen through the per-request scoped reader.
    let app_state = AppState::with_backend(Arc::new(NoAccess), String::new(), 0)?;
    let api = api_routes()
        .layer(middleware::from_fn_with_state(team.clone(), scoped))
        .with_state(app_state);
    let account = Router::new()
        .route("/api/v1/login", post(login))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/me", get(me))
        .route("/api/v1/orgs/{org}/select", post(select_org))
        .route("/api/v1/access-log", get(access_log))
        .route("/api/v1/device/code", post(device_code))
        .route("/api/v1/device/token", post(device_token))
        .route("/api/v1/device/logout", post(device_logout))
        .route("/api/v1/device/pending", get(device_pending))
        .route("/api/v1/device/approve", post(device_approve))
        .route("/api/v1/devices", get(devices))
        .route("/api/v1/team/directory", get(directory))
        .route("/api/v1/devices/{id}/revoke", post(revoke_device))
        .route("/api/v1/policy", get(policy_current))
        .route("/api/v1/policy/key", get(policy_key))
        .route("/api/v1/exemptions", post(exemption_request))
        .route("/api/v1/device/approvals", post(device_approval_request))
        .route("/api/v1/device/approvals/{id}", get(device_approval_answer))
        .route("/api/v1/team/approvals", get(team_approvals))
        .route("/api/v1/team/approvals/{id}", post(team_approval_answer))
        .route(
            "/api/v1/sync",
            post(sync_upload).layer(axum::extract::DefaultBodyLimit::max(MAX_SYNC_BODY)),
        )
        .with_state(team.clone());
    Ok(account
        .merge(api)
        .fallback(get(assets::serve))
        .layer(middleware::from_fn_with_state(team, guard)))
}

fn json_error(status: StatusCode, msg: &str) -> Response {
    (status, axum::Json(json!({ "error": msg }))).into_response()
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.to_owned())
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Run blocking control-plane work off the async runtime.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, helmlock_store::Error> + Send + 'static,
) -> Result<T, Response> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "team request failed");
            Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server error",
            ))
        }
        Err(_) => Err(json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server error",
        )),
    }
}

/// Cross-site and CSRF checks plus security headers, for every response.
async fn guard(State(team): State<TeamState>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let cross_site = h
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() == b"cross-site");
    let origin_ok = match h.get(header::ORIGIN).map(|o| o.to_str()) {
        None => true,
        Some(Ok(o)) => o == team.0.cfg.public_origin,
        Some(Err(_)) => false,
    };
    let mut resp = if cross_site || !origin_ok {
        json_error(StatusCode::FORBIDDEN, "cross-site request")
    } else if *req.method() == Method::POST {
        // Browsers can't send JSON cross-origin without a preflight, and the
        // Origin of a POST is always sent by current browsers.
        let is_json = h
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json"));
        // Laptops (not browsers) call the device endpoints; they carry no
        // cookies, so there is nothing for a cross-site request to ride on.
        let cookieless = DEVICE_CLIENT_PATHS.contains(&req.uri().path());
        if !is_json || (h.get(header::ORIGIN).is_none() && !cookieless) {
            json_error(StatusCode::FORBIDDEN, "expected a same-origin JSON request")
        } else {
            next.run(req).await
        }
    } else if matches!(*req.method(), Method::GET | Method::HEAD) {
        next.run(req).await
    } else {
        json_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
    };
    security_headers(resp.headers_mut());
    resp
}

/// For the shared read API: require a login with a selected organization,
/// give the request a reader scoped to it, and log the access.
async fn scoped(State(team): State<TeamState>, mut req: Request, next: Next) -> Response {
    let Some(token) = cookie_token(req.headers()) else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let path = req.uri().path().to_owned();
    let t = team.clone();
    let resolved = blocking(move || {
        let ctl = &t.0.control;
        let Some(login) = ctl.login(&token)? else {
            return Ok(Err(StatusCode::UNAUTHORIZED));
        };
        let Some(org) = login.org_id else {
            return Ok(Err(StatusCode::CONFLICT));
        };
        let Some(viewer) = ctl.viewer(&org, &login.user.id)? else {
            return Ok(Err(StatusCode::FORBIDDEN));
        };
        if path != "/api/v1/meta" {
            let action = if path.ends_with("/export") {
                "export"
            } else {
                "view"
            };
            ctl.log_access(&org, &login.user.id, action, &path)?;
        }
        // Full content is encrypted with the organization's key.
        let cipher = ctl.org_cipher(&org)?.ok_or_else(|| {
            helmlock_store::Error::Db(format!("organization {org} has no data key"))
        })?;
        let mut backend = PostgresBackend::new(&t.0.cfg.database_url, &org)?
            .for_viewer(viewer)
            .with_cipher(cipher.clone());
        if let Some(b) = &t.0.cfg.blobs {
            backend = backend.with_blobs(Arc::new(b.for_org(&org, cipher)?));
        }
        Ok(Ok(backend))
    })
    .await;
    match resolved {
        Err(resp) => resp,
        Ok(Err(StatusCode::UNAUTHORIZED)) => json_error(StatusCode::UNAUTHORIZED, "unauthorized"),
        Ok(Err(StatusCode::CONFLICT)) => {
            json_error(StatusCode::CONFLICT, "select an organization first")
        }
        Ok(Err(status)) => json_error(status, "forbidden"),
        Ok(Ok(backend)) => {
            req.extensions_mut()
                .insert(RequestBackend(Arc::new(backend)));
            next.run(req).await
        }
    }
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

fn session_cookie(team: &TeamState, value: &str, max_age: u64) -> Option<HeaderValue> {
    let secure = if team.0.cfg.public_origin.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
    ))
    .ok()
}

fn too_many_failures(team: &TeamState, email: &str) -> bool {
    let mut f = team.0.failures.lock().unwrap_or_else(|e| e.into_inner());
    f.retain(|_, (_, since)| since.elapsed() < FAILURE_WINDOW);
    f.get(email).is_some_and(|(n, _)| *n >= MAX_FAILURES)
}

fn record_failure(team: &TeamState, email: &str) {
    let mut f = team.0.failures.lock().unwrap_or_else(|e| e.into_inner());
    if f.len() > 100_000 {
        f.clear();
    }
    let e = f.entry(email.to_owned()).or_insert((0, Instant::now()));
    e.0 += 1;
}

async fn login(State(team): State<TeamState>, body: axum::Json<LoginBody>) -> Response {
    let email = body.email.trim().to_lowercase();
    if too_many_failures(&team, &email) {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed sign-ins; try again later",
        );
    }
    let (t, password, em) = (team.clone(), body.password.clone(), email.clone());
    let result = blocking(move || {
        let Some(user) = t.0.auth.authenticate(&em, &password)? else {
            return Ok(None);
        };
        let token =
            t.0.control
                .start_login(&user.id, LOGIN_TTL.as_millis() as i64)?;
        let orgs = t.0.control.memberships(&user.id)?;
        // With a single organization, select it right away.
        if let [only] = orgs.as_slice() {
            t.0.control.select_org(&token, &only.org_id)?;
        }
        Ok(Some((user, orgs, token)))
    })
    .await;
    match result {
        Err(resp) => resp,
        Ok(None) => {
            record_failure(&team, &email);
            json_error(StatusCode::UNAUTHORIZED, "wrong email or password")
        }
        Ok(Some((user, orgs, token))) => {
            let mut resp = axum::Json(json!({ "user": user, "orgs": orgs })).into_response();
            if let Some(c) = session_cookie(&team, &token, LOGIN_TTL.as_secs()) {
                resp.headers_mut().insert(header::SET_COOKIE, c);
            }
            resp
        }
    }
}

async fn logout(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_token(&headers) {
        let t = team.clone();
        if let Err(resp) = blocking(move || t.0.control.end_login(&token)).await {
            return resp;
        }
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    if let Some(c) = session_cookie(&team, "", 0) {
        resp.headers_mut().insert(header::SET_COOKIE, c);
    }
    resp
}

async fn me(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let Some(token) = cookie_token(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let t = team.clone();
    match blocking(move || {
        let Some(login) = t.0.control.login(&token)? else {
            return Ok(None);
        };
        let orgs = t.0.control.memberships(&login.user.id)?;
        Ok(Some(
            json!({ "user": login.user, "orgs": orgs, "org": login.org_id }),
        ))
    })
    .await
    {
        Err(resp) => resp,
        Ok(None) => json_error(StatusCode::UNAUTHORIZED, "unauthorized"),
        Ok(Some(v)) => axum::Json(v).into_response(),
    }
}

async fn select_org(
    State(team): State<TeamState>,
    headers: HeaderMap,
    UrlPath(org): UrlPath<String>,
) -> Response {
    let Some(token) = cookie_token(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let t = team.clone();
    match blocking(move || {
        if t.0.control.login(&token)?.is_none() {
            return Ok(None);
        }
        t.0.control.select_org(&token, &org).map(Some)
    })
    .await
    {
        Err(resp) => resp,
        Ok(None) => json_error(StatusCode::UNAUTHORIZED, "unauthorized"),
        // Not a member: indistinguishable from a missing organization.
        Ok(Some(false)) => json_error(StatusCode::NOT_FOUND, "not found"),
        Ok(Some(true)) => StatusCode::NO_CONTENT.into_response(),
    }
}

async fn access_log(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let Some(token) = cookie_token(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let t = team.clone();
    match blocking(move || {
        let ctl = &t.0.control;
        let Some(login) = ctl.login(&token)? else {
            return Ok(Err(StatusCode::UNAUTHORIZED));
        };
        let Some(org) = login.org_id else {
            return Ok(Err(StatusCode::CONFLICT));
        };
        match ctl.role(&org, &login.user.id)? {
            Some(Role::Owner | Role::Admin) => {}
            _ => return Ok(Err(StatusCode::FORBIDDEN)),
        }
        ctl.log_access(&org, &login.user.id, "view", "/api/v1/access-log")?;
        Ok(Ok(ctl.access_log(&org, 1000)?))
    })
    .await
    {
        Err(resp) => resp,
        Ok(Err(status)) => json_error(status, "not allowed"),
        Ok(Ok(entries)) => axum::Json(json!({ "entries": entries })).into_response(),
    }
}

/// Serve team mode on `listen` until the process ends. Put a TLS-terminating
/// proxy in front (`docs/team-server.md`); `public_origin` is its URL.
pub fn serve(team: TeamState, listen: std::net::SocketAddr) -> std::io::Result<()> {
    let app = router(team)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(listen).await?;
        tracing::info!(%listen, "team server listening");
        axum::serve(listener, app).await
    })
}
// ---- device login (RFC 8628) ---------------------------------------------

#[derive(Deserialize)]
struct DeviceCodeBody {
    #[serde(default)]
    name: String,
}

/// A laptop starts a login (`helmlock login`).
async fn device_code(State(team): State<TeamState>, body: axum::Json<DeviceCodeBody>) -> Response {
    {
        let mut s = team
            .0
            .device_starts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if s.0.elapsed() >= Duration::from_secs(60) {
            *s = (Instant::now(), 0);
        }
        s.1 += 1;
        if s.1 > MAX_DEVICE_STARTS_PER_MIN {
            return json_error(StatusCode::TOO_MANY_REQUESTS, "slow_down");
        }
    }
    let t = team.clone();
    let name = body.name.clone();
    match blocking(move || t.0.control.start_device(&name)).await {
        Err(resp) => resp,
        Ok(start) => axum::Json(json!({
            "device_code": start.device_code,
            "user_code": start.user_code,
            "verification_uri": format!("{}/device", team.0.cfg.public_origin),
            "verification_uri_complete": format!("{}/device?code={}", team.0.cfg.public_origin, start.user_code),
            "expires_in": start.expires_in_secs,
            "interval": start.interval_secs,
        }))
        .into_response(),
    }
}

#[derive(Deserialize)]
struct DeviceTokenBody {
    device_code: String,
}

/// The laptop polls; RFC 8628 error codes until approved.
async fn device_token(
    State(team): State<TeamState>,
    body: axum::Json<DeviceTokenBody>,
) -> Response {
    use helmlock_store::team::DevicePoll;
    let t = team.clone();
    let code = body.device_code.clone();
    match blocking(move || t.0.control.poll_device(&code)).await {
        Err(resp) => resp,
        Ok(DevicePoll::Pending) => json_error(StatusCode::BAD_REQUEST, "authorization_pending"),
        Ok(DevicePoll::Denied) => json_error(StatusCode::BAD_REQUEST, "access_denied"),
        Ok(DevicePoll::Expired) => json_error(StatusCode::BAD_REQUEST, "expired_token"),
        Ok(DevicePoll::Approved {
            token,
            device_id,
            org_id,
        }) => axum::Json(json!({
            "access_token": token,
            "token_type": "Bearer",
            "device_id": device_id,
            "org": org_id,
        }))
        .into_response(),
    }
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_owned())
}

/// `helmlock logout`: revoke the calling device's token.
async fn device_logout(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let t = team.clone();
    match blocking(move || t.0.control.revoke_device_token(&token)).await {
        Err(resp) => resp,
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => json_error(StatusCode::UNAUTHORIZED, "unauthorized"),
    }
}

/// The signed-in user's login and selected organization, or an error response.
async fn signed_in(
    team: &TeamState,
    headers: &HeaderMap,
) -> Result<helmlock_store::team::Login, Response> {
    let Some(token) = cookie_token(headers) else {
        return Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let t = team.clone();
    match blocking(move || t.0.control.login(&token)).await? {
        Some(l) => Ok(l),
        None => Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

#[derive(Deserialize)]
struct PendingQuery {
    code: String,
}

/// What the approval page shows: the device name waiting under a code.
async fn device_pending(
    State(team): State<TeamState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<PendingQuery>,
) -> Response {
    if let Err(resp) = signed_in(&team, &headers).await {
        return resp;
    }
    let t = team.clone();
    match blocking(move || t.0.control.pending_device(&q.code)).await {
        Err(resp) => resp,
        Ok(None) => json_error(StatusCode::NOT_FOUND, "no such code, or it expired"),
        Ok(Some(name)) => axum::Json(json!({ "device_name": name })).into_response(),
    }
}

#[derive(Deserialize)]
struct ApproveBody {
    user_code: String,
    approve: bool,
}

/// A signed-in member approves or denies a device for the selected org.
async fn device_approve(
    State(team): State<TeamState>,
    headers: HeaderMap,
    body: axum::Json<ApproveBody>,
) -> Response {
    let login = match signed_in(&team, &headers).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let Some(org) = login.org_id else {
        return json_error(StatusCode::CONFLICT, "select an organization first");
    };
    let t = team.clone();
    let (code, approve, uid) = (body.user_code.clone(), body.approve, login.user.id.clone());
    match blocking(move || {
        let ok = t.0.control.decide_device(&code, &uid, &org, approve)?;
        if ok {
            let action = if approve {
                "approve-device"
            } else {
                "deny-device"
            };
            t.0.control.log_access(&org, &uid, action, &code)?;
        }
        Ok(ok)
    })
    .await
    {
        Err(resp) => resp,
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "no such code, or it expired"),
    }
}

/// The signed-in user's devices.
async fn devices(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let login = match signed_in(&team, &headers).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let t = team.clone();
    match blocking(move || t.0.control.devices(&login.user.id)).await {
        Err(resp) => resp,
        Ok(d) => axum::Json(json!({ "devices": d })).into_response(),
    }
}

async fn revoke_device(
    State(team): State<TeamState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let login = match signed_in(&team, &headers).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let t = team.clone();
    match blocking(move || t.0.control.revoke_device(&login.user.id, &id)).await {
        Err(resp) => resp,
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "not found"),
    }
}

// ---- sync (V1 B4) ----------------------------------------------------------

/// Largest sync upload accepted.
pub const MAX_SYNC_BODY: usize = 48 * 1024 * 1024;

/// A laptop uploads a batch (`helmlock sync`). The device token decides
/// the user and organization; nothing in the batch can choose them.
async fn sync_upload(
    State(team): State<TeamState>,
    headers: HeaderMap,
    body: axum::Json<helmlock_store::sync::Batch>,
) -> Response {
    let Some(token) = bearer(&headers) else {
        return json_error(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let t = team.clone();
    let batch = body.0;
    match blocking(move || {
        let ctl = &t.0.control;
        let Some(dev) = ctl.device_login(&token)? else {
            return Ok(None);
        };
        let cipher = ctl.org_cipher(&dev.org_id)?.ok_or_else(|| {
            helmlock_store::Error::Db(format!("organization {} has no data key", dev.org_id))
        })?;
        let db = helmlock_store::pg::PgDb::connect(&t.0.cfg.database_url, &dev.org_id)?
            .with_cipher(cipher);
        match helmlock_store::sync::ingest(&db, &batch, &dev.user_id, &dev.device_id) {
            Ok(mut stats) => {
                // Alerts and exports, in the background.
                let findings = std::mem::take(&mut stats.new_findings);
                if !findings.is_empty() {
                    crate::alerts::deliver(
                        ctl.destinations(&dev.org_id)?,
                        findings,
                        dev.org_id.clone(),
                        t.0.cfg.public_origin.clone(),
                        t.0.cfg.allow_private_destinations,
                    );
                }
                Ok(Some(Ok((dev.org_id, stats))))
            }
            // Validation problems are the client's; report them.
            Err(helmlock_store::Error::Db(m)) if m.starts_with("sync:") => Ok(Some(Err(m))),
            Err(e) => Err(e),
        }
    })
    .await
    {
        Err(resp) => resp,
        Ok(None) => json_error(StatusCode::UNAUTHORIZED, "unauthorized"),
        Ok(Some(Err(m))) => json_error(StatusCode::BAD_REQUEST, &m),
        Ok(Some(Ok((org, stats)))) => {
            axum::Json(json!({ "org": org, "stats": stats })).into_response()
        }
    }
}

// ---- team directory (V1 B5) ------------------------------------------------

/// The selected organization's members and projects, for the UI's
/// developer and project filters.
async fn directory(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let login = match signed_in(&team, &headers).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let Some(org) = login.org_id else {
        return json_error(StatusCode::CONFLICT, "select an organization first");
    };
    let t = team.clone();
    let uid = login.user.id.clone();
    match blocking(move || {
        let ctl = &t.0.control;
        if ctl.role(&org, &uid)?.is_none() {
            return Ok(None);
        }
        Ok(Some((ctl.org_members(&org)?, ctl.org_projects(&org)?)))
    })
    .await
    {
        Err(resp) => resp,
        Ok(None) => json_error(StatusCode::FORBIDDEN, "forbidden"),
        Ok(Some((members, projects))) => {
            axum::Json(json!({ "members": members, "projects": projects })).into_response()
        }
    }
}

// ---- signed team policy (Phase C, C8a) --------------------------------------

/// The calling device, from its bearer token.
async fn device_of(
    team: &TeamState,
    headers: &HeaderMap,
) -> Result<helmlock_store::team::DeviceLogin, Response> {
    let Some(token) = bearer(headers) else {
        return Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let t = team.clone();
    match blocking(move || t.0.control.device_login(&token)).await? {
        Some(d) => Ok(d),
        None => Err(json_error(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

/// The organization's policy key, which `helmlock login` pins.
async fn policy_key(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let dev = match device_of(&team, &headers).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let t = team.clone();
    let org = dev.org_id.clone();
    match blocking(move || t.0.control.policy_public_key(&org)).await {
        Err(resp) => resp,
        Ok(key) => axum::Json(json!({
            "org": dev.org_id,
            "public_key": key,
            "fingerprint": helmlock_core::org_policy::key_fingerprint(&key),
        }))
        .into_response(),
    }
}

/// The newest signed policy of the device's organization (204: none yet).
async fn policy_current(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let dev = match device_of(&team, &headers).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let t = team.clone();
    match blocking(move || t.0.control.current_policy(&dev.org_id)).await {
        Err(resp) => resp,
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Ok(Some(doc)) => axum::Json(doc).into_response(),
    }
}

#[derive(Deserialize)]
struct ExemptionBody {
    rule: String,
    #[serde(default)]
    project: Option<String>,
    until: i64,
    reason: String,
}

/// `helmlock exempt request`: a developer asks for an exemption; an admin
/// grants or denies it.
async fn exemption_request(
    State(team): State<TeamState>,
    headers: HeaderMap,
    body: axum::Json<ExemptionBody>,
) -> Response {
    let dev = match device_of(&team, &headers).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let b = body.0;
    if b.project.as_ref().is_some_and(|p| p.len() > 4096) || b.rule.len() > 200 {
        return json_error(StatusCode::BAD_REQUEST, "invalid request");
    }
    let t = team.clone();
    match tokio::task::spawn_blocking(move || {
        t.0.control.request_exemption(
            &dev.org_id,
            &dev.user_id,
            &b.rule,
            b.project.as_deref(),
            b.until,
            &b.reason,
        )
    })
    .await
    {
        Ok(Ok(id)) => (StatusCode::CREATED, axum::Json(json!({ "id": id }))).into_response(),
        // Validation messages are written for the requester.
        Ok(Err(helmlock_store::Error::Db(m))) if !m.starts_with("postgres") => {
            json_error(StatusCode::BAD_REQUEST, &m)
        }
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "server error"),
    }
}

// ---- team approvals (Phase C, C8b) -----------------------------------------

/// A laptop's `helmlock up` forwards a team approval request.
async fn device_approval_request(
    State(team): State<TeamState>,
    headers: HeaderMap,
    body: axum::Json<helmlock_core::approval::Request>,
) -> Response {
    let dev = match device_of(&team, &headers).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let req = body.0;
    let t = team.clone();
    let res = tokio::task::spawn_blocking(move || {
        let ctl = &t.0.control;
        ctl.create_team_approval(&dev.org_id, &dev.device_id, &dev.user_id, &req)?;
        if let Some(a) = ctl
            .team_approvals(&dev.org_id)?
            .into_iter()
            .find(|a| a.id == req.id && a.status == "pending")
        {
            crate::alerts::notify_approval(
                ctl.destinations(&dev.org_id)?,
                a,
                t.0.cfg.public_origin.clone(),
                t.0.cfg.allow_private_destinations,
            );
        }
        Ok::<_, helmlock_store::Error>(())
    })
    .await;
    match res {
        Ok(Ok(())) => StatusCode::CREATED.into_response(),
        Ok(Err(helmlock_store::Error::Db(m))) if m.starts_with("approval:") => {
            json_error(StatusCode::BAD_REQUEST, &m)
        }
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "server error"),
    }
}

/// The signed answer to one of the calling device's requests (204: none yet).
async fn device_approval_answer(
    State(team): State<TeamState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Response {
    let dev = match device_of(&team, &headers).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let t = team.clone();
    match blocking(move || {
        t.0.control
            .team_approval_answer(&dev.org_id, &dev.device_id, &id)
    })
    .await
    {
        Err(resp) => resp,
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Ok(Some(a)) => axum::Json(a).into_response(),
    }
}

/// The selected organization's team approval requests (owners and admins).
async fn team_approvals(State(team): State<TeamState>, headers: HeaderMap) -> Response {
    let login = match signed_in(&team, &headers).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let Some(org) = login.org_id else {
        return json_error(StatusCode::CONFLICT, "select an organization first");
    };
    let t = team.clone();
    let uid = login.user.id.clone();
    match blocking(move || {
        let ctl = &t.0.control;
        match ctl.role(&org, &uid)? {
            Some(Role::Owner | Role::Admin) => Ok(Some(ctl.team_approvals(&org)?)),
            _ => Ok(None),
        }
    })
    .await
    {
        Err(resp) => resp,
        Ok(None) => json_error(
            StatusCode::FORBIDDEN,
            "only owners and admins answer approvals",
        ),
        Ok(Some(list)) => {
            axum::Json(json!({ "approvals": list, "me": login.user.id })).into_response()
        }
    }
}

#[derive(Deserialize)]
struct TeamAnswerBody {
    verdict: helmlock_core::approval::Verdict,
    #[serde(default)]
    scope: helmlock_core::approval::Scope,
    #[serde(default)]
    window_minutes: Option<i64>,
    /// `navigator.webdriver` in the answering browser.
    #[serde(default)]
    automated: bool,
}

/// An owner or admin (not the requester) answers a team approval request.
async fn team_approval_answer(
    State(team): State<TeamState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
    body: axum::Json<TeamAnswerBody>,
) -> Response {
    let login = match signed_in(&team, &headers).await {
        Ok(l) => l,
        Err(resp) => return resp,
    };
    let Some(org) = login.org_id else {
        return json_error(StatusCode::CONFLICT, "select an organization first");
    };
    let b = body.0;
    if b.automated {
        return json_error(
            StatusCode::FORBIDDEN,
            "answers from an automated browser are refused",
        );
    }
    let t = team.clone();
    let uid = login.user.id.clone();
    let res = tokio::task::spawn_blocking(move || {
        let ctl = &t.0.control;
        let a = ctl.answer_team_approval(
            &org,
            &id,
            &uid,
            b.verdict,
            b.scope,
            b.window_minutes.map(|m| m.saturating_mul(60_000)),
        )?;
        ctl.log_access(&org, &uid, &format!("approval-{}", b.verdict.as_str()), &id)?;
        Ok::<_, helmlock_store::Error>(a)
    })
    .await;
    match res {
        Ok(Ok(a)) => axum::Json(json!({
            "id": a.id,
            "verdict": a.verdict.as_str(),
            "scope": a.scope.as_str(),
            "until": a.until,
        }))
        .into_response(),
        Ok(Err(helmlock_store::Error::Db(m))) if m.starts_with("approval:") => {
            json_error(StatusCode::CONFLICT, m.trim_start_matches("approval: "))
        }
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "server error"),
    }
}
