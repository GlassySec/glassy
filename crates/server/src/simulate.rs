//! What a rule would have done (Phase C, C6), for its page in the UI.
//!
//! The UI never changes policy (decision D11): this returns the simulation,
//! the `rules.toml` snippet and the command to run in a terminal.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use helmlock_core::policy::Decision;
use serde::Deserialize;
use serde_json::json;

use crate::AppState;

#[derive(Deserialize)]
pub(crate) struct Params {
    rule: String,
    decision: String,
    #[serde(default)]
    days: Option<u64>,
}

/// `GET /api/v1/simulate?rule=ID&decision=block&days=30`.
pub(crate) async fn rule(State(state): State<AppState>, Query(p): Query<Params>) -> Response {
    let Some(root) = state.0.data_root.clone() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "simulation runs on the local app" })),
        )
            .into_response();
    };
    let Some(decision) = Decision::parse(&p.decision) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unknown decision" })),
        )
            .into_response();
    };
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let current = std::fs::read_to_string(root.join("rules.toml")).unwrap_or_default();
        let src = helmlock_core::policy_text::with_decision(&current, &p.rule, decision.as_str());
        let src = helmlock_store::canary::with_canaries(&root, Some(src)).unwrap_or_default();
        let rules = helmlock_core::risk::RuleSet::load(Some(&src)).map_err(|e| e.to_string())?;
        let db = helmlock_store::DataDir::at(root).db_path();
        let store = helmlock_store::Store::open_read_only(&db).map_err(|e| e.to_string())?;
        let since =
            now.saturating_sub(i64::try_from(p.days.unwrap_or(30)).unwrap_or(30) * 86_400_000);
        let sim =
            helmlock_store::simulate::simulate(store.conn(), &rules, Some(since), Some(&p.rule))
                .map_err(|e| e.to_string())?;
        let outcome = sim.rules.into_iter().next();
        Ok(json!({
            "rule_id": p.rule,
            "decision": decision.as_str(),
            "days": p.days.unwrap_or(30),
            "events": sim.events,
            "actions": outcome.as_ref().map_or(0, |o| o.actions),
            "sessions": outcome.as_ref().map_or(0, |o| o.sessions),
            "projects": outcome.as_ref().map_or(0, |o| o.projects),
            "examples": outcome.map(|o| o.examples).unwrap_or_default(),
            "snippet": format!("[decisions]\n\"{}\" = \"{}\"\n", p.rule, decision.as_str()),
            "command": format!("helmlock policy set {} {}", p.rule, decision.as_str()),
        }))
    })
    .await
    .unwrap_or_else(|_| Err("the simulation failed".into()));
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}
