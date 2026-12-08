//! The Approvals page's API (Phase C, C3b): the pending approval requests,
//! and the local server's only state-changing endpoint, answering one.
//!
//! Answering needs everything reading needs (the sign-in cookie, the right
//! `Host`, no cross-site fetch), plus a present same-origin `Origin` and the
//! per-launch CSRF token in `X-Glassbox-Csrf` (the guard in `lib.rs`
//! checks both). Answers from a browser that reports automation
//! (`navigator.webdriver`) are refused: a speed bump against an agent
//! driving the browser, not a boundary (docs/approvals.md).

use std::path::PathBuf;

use axum::Json;
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use glassbox_core::approval::{Scope, Verdict};
use glassbox_hooks::approval;
use serde::Deserialize;
use serde_json::json;

use crate::AppState;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn not_local() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "approvals are answered on the computer that asked" })),
    )
        .into_response()
}

/// `GET /api/v1/approvals`: requests waiting for an answer, newest first,
/// and the CSRF token for answering.
pub(crate) async fn list(State(state): State<AppState>) -> Response {
    let Some(root) = state.0.data_root.clone() else {
        return not_local();
    };
    let shown = state.clone();
    let pending = tokio::task::spawn_blocking(move || {
        let now = now_ms();
        let Some(key) = approval::key(&root, false).ok().flatten() else {
            return Vec::new();
        };
        let pending = approval::pending(&root, &key, now);
        if let Ok(mut seen) = shown.0.shown.lock() {
            for r in &pending {
                seen.entry(r.id.clone()).or_insert(now);
            }
        }
        pending
    })
    .await
    .unwrap_or_default();
    let items: Vec<_> = pending
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "created": r.created,
                "expires": r.expires,
                "agent": r.agent,
                "session": r.session,
                "project": r.project,
                "kind": r.kind,
                "tool": r.tool,
                "summary": r.summary,
                "why": r.why,
                "rules": r.rules,
                "code": r.code,
            })
        })
        .collect();
    Json(json!({ "csrf": state.0.csrf, "approvals": items })).into_response()
}

#[derive(Deserialize)]
pub(crate) struct AnswerBody {
    verdict: Verdict,
    #[serde(default)]
    scope: Scope,
    /// For `window`: how long.
    #[serde(default)]
    window_minutes: Option<u64>,
    /// `navigator.webdriver` in the answering browser.
    #[serde(default)]
    automated: bool,
}

/// `POST /api/v1/approvals/{id}`: answer a request.
pub(crate) async fn answer(
    State(state): State<AppState>,
    UrlPath(id): UrlPath<String>,
    Json(body): Json<AnswerBody>,
) -> Response {
    let Some(root) = state.0.data_root.clone() else {
        return not_local();
    };
    if body.automated {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "answers from an automated browser are refused; answer in your own browser or with `glassbox approve`" })),
        )
            .into_response();
    }
    let shown_at = state.0.shown.lock().ok().and_then(|s| s.get(&id).copied());
    let result = tokio::task::spawn_blocking(move || answer_blocking(root, &id, &body, shown_at))
        .await
        .unwrap_or_else(|_| Err("the answer couldn't be recorded".into()));
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::CONFLICT, Json(json!({ "error": e }))).into_response(),
    }
}

fn answer_blocking(
    root: PathBuf,
    id: &str,
    body: &AnswerBody,
    shown_at: Option<i64>,
) -> Result<serde_json::Value, String> {
    let now = now_ms();
    let settings = glassbox_hooks::load_policy(&root, now).rules.approvals();
    let until = match body.scope {
        Scope::Window => {
            let minutes = body.window_minutes.unwrap_or(60);
            if minutes == 0 || minutes > settings.max_window_hours.saturating_mul(60) {
                return Err(format!(
                    "a window can last at most {} h",
                    settings.max_window_hours
                ));
            }
            Some(now.saturating_add(i64::try_from(minutes).unwrap_or(0) * 60_000))
        }
        _ => None,
    };
    let answerer = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local user".into());
    let a = approval::answer(
        &root,
        id,
        body.verdict,
        body.scope,
        until,
        "ui",
        &answerer,
        shown_at.unwrap_or(now),
        now,
    )
    .map_err(|e| e.to_string())?;
    Ok(json!({
        "id": a.id,
        "verdict": a.verdict.as_str(),
        "scope": a.scope.as_str(),
        "until": a.until,
        "suspicious": a.suspicious,
    }))
}
