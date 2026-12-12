//! helmlock's own decisions and integrity events, for the UI: what the hook
//! decided about a session's tool calls (blocked, asked and how it ended,
//! warned, guided, paused, failed), and events such as a pause or a removed
//! hook. Read from the `decisions`, `approvals` and `integrity_events`
//! tables the importer fills from receipts (Phase C).
//!
//! Local store only: the team server keeps synced receipts in
//! `team_receipts`, which [`crate::backend::ReadStore`] doesn't read yet.

use serde::Serialize;
use serde_json::Value as Json;

use crate::Error;
use crate::db::{Db, Row};

/// One rule that matched, and the decision it asked for.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DecisionRule {
    pub id: String,
    pub decision: String,
}

/// How an `ask` ended, from its approval receipts.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ApprovalOutcome {
    pub id: String,
    /// The last step: `requested`, `answered`, `used`, `timed_out`,
    /// `refused`, …
    pub step: String,
    /// `approved` or `denied`, once someone answered.
    pub verdict: Option<String>,
    pub scope: Option<String>,
    /// Where the answer came from (`ui`, `terminal`, `team`, `native`, …).
    pub channel: Option<String>,
}

/// What the hook decided about one action.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DecisionSummary {
    pub id: String,
    /// The tool call it was about, once imported and linked.
    pub event_id: Option<String>,
    pub tool_use_id: Option<String>,
    pub ts: i64,
    /// `pre` (before the action), `post` or `prompt`.
    pub phase: String,
    /// `warn`, `guide`, `ask` or `block` (or `observe` for a fail mode).
    pub decision: String,
    /// The agent was actually stopped or asked; `false` for "detected, not
    /// prevented" and for decisions made while enforcement was paused.
    pub enforced: bool,
    pub paused: bool,
    pub summary: String,
    pub rules: Vec<DecisionRule>,
    pub message: Option<String>,
    pub guidance: Option<String>,
    /// Set when helmlock itself failed and fell back (`open` or `closed`).
    pub fail_mode: Option<String>,
    pub signed: bool,
    pub approval: Option<ApprovalOutcome>,
}

/// An integrity event: a pause, a removed hook, a policy fallback, a reset
/// session history, ….
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct IntegrityItem {
    pub id: String,
    pub ts: i64,
    pub kind: String,
    pub agent: Option<String>,
    pub session_id: Option<String>,
    pub detail: String,
}

/// A session's decisions (in time order) and its integrity events.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct SessionDecisions {
    pub decisions: Vec<DecisionSummary>,
    pub integrity: Vec<IntegrityItem>,
}

fn rules_of(v: &Json) -> Vec<DecisionRule> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some(DecisionRule {
                        id: r.get("id")?.as_str()?.to_owned(),
                        decision: r
                            .get("decision")
                            .and_then(Json::as_str)
                            .unwrap_or("")
                            .to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn decision_row(r: &Row) -> Result<DecisionSummary, Error> {
    Ok(DecisionSummary {
        id: r.text(0)?,
        event_id: r.opt_text(1)?,
        tool_use_id: r.opt_text(2)?,
        ts: r.int(3)?,
        phase: r.text(4)?,
        decision: r.text(5)?,
        enforced: r.flag(6)?,
        paused: r.flag(7)?,
        summary: r.text(8)?,
        rules: rules_of(&r.json(9)?),
        message: r.opt_text(10)?,
        guidance: r.opt_text(11)?,
        fail_mode: r.opt_text(12)?,
        signed: r.flag(13)?,
        approval: None,
    })
}

fn integrity_row(r: &Row) -> Result<IntegrityItem, Error> {
    Ok(IntegrityItem {
        id: r.text(0)?,
        ts: r.int(1)?,
        kind: r.text(2)?,
        agent: r.opt_text(3)?,
        session_id: r.opt_text(4)?,
        detail: r.text(5)?,
    })
}

const INTEGRITY_COLS: &str = "id, ts, kind, agent, session_id, detail";

/// A session's decisions, each with how its approval ended (if it asked),
/// and the integrity events recorded for the session.
pub fn session_decisions(db: &dyn Db, session_id: &str) -> Result<SessionDecisions, Error> {
    let mut decisions = db
        .query(
            "SELECT id, event_id, tool_use_id, ts, phase, decision, enforced, paused, summary,
                    rules, message, guidance, fail_mode, signed
             FROM decisions WHERE session_id = ?1 ORDER BY ts, id",
            &[session_id.into()],
        )?
        .iter()
        .map(decision_row)
        .collect::<Result<Vec<_>, _>>()?;
    // Approval steps in time order: the last step wins, the last answer
    // gives the verdict.
    let steps = db.query(
        "SELECT decision_id, approval_id, step, verdict, scope, channel
         FROM approvals WHERE session_id = ?1 AND decision_id IS NOT NULL
         ORDER BY ts, id",
        &[session_id.into()],
    )?;
    for s in &steps {
        let decision_id = s.text(0)?;
        let Some(d) = decisions.iter_mut().find(|d| d.id == decision_id) else {
            continue;
        };
        let o = d.approval.get_or_insert_with(|| ApprovalOutcome {
            id: String::new(),
            step: String::new(),
            verdict: None,
            scope: None,
            channel: None,
        });
        o.id = s.text(1)?;
        o.step = s.text(2)?;
        if let Some(v) = s.opt_text(3)? {
            o.verdict = Some(v);
            o.scope = s.opt_text(4)?;
            o.channel = s.opt_text(5)?;
        }
    }
    let integrity = db
        .query(
            &format!(
                "SELECT {INTEGRITY_COLS} FROM integrity_events WHERE session_id = ?1 ORDER BY ts, id"
            ),
            &[session_id.into()],
        )?
        .iter()
        .map(integrity_row)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SessionDecisions {
        decisions,
        integrity,
    })
}

/// The most recent integrity events, newest first.
pub fn recent_integrity(db: &dyn Db, limit: i64) -> Result<Vec<IntegrityItem>, Error> {
    db.query(
        &format!("SELECT {INTEGRITY_COLS} FROM integrity_events ORDER BY ts DESC, id LIMIT ?1"),
        &[limit.into()],
    )?
    .iter()
    .map(integrity_row)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn decision(s: &Store, id: &str, ts: i64, decision: &str) -> Result<(), Error> {
        s.conn().execute(
            "INSERT INTO decisions (id, event_id, tool_use_id, session_id, agent, ts, phase,
                 decision, enforced, kind, tool_name, summary, rules, message, guidance,
                 policy_fingerprint, policy_source, paused, fail_mode, fail_reason, latency_us,
                 signed, receipt_hash)
             VALUES (?1, NULL, ?1, 's', 'claude-code', ?2, 'pre', ?3, 1, 'shell_command', 'Bash',
                 'npm publish', '[{\"id\":\"supply-chain.publish\",\"decision\":\"ask\",\"layer\":\"user\"}]',
                 'Publishing a package needs your approval.', NULL, 'fp', 'user', 0, NULL,
                 NULL, 900, 1, 'h')",
            rusqlite::params![id, ts, decision],
        )?;
        Ok(())
    }

    fn step(
        s: &Store,
        decision_id: &str,
        ts: i64,
        step: &str,
        verdict: Option<&str>,
    ) -> Result<(), Error> {
        s.conn().execute(
            "INSERT INTO approvals (id, approval_id, ts, step, agent, session_id, decision_id,
                 summary, verdict, scope, channel, signed, receipt_hash)
             VALUES (?1, 'apr_1', ?2, ?3, 'claude-code', 's', ?4, 'npm publish', ?5,
                 CASE WHEN ?5 IS NULL THEN NULL ELSE 'once' END,
                 CASE WHEN ?5 IS NULL THEN NULL ELSE 'ui' END, 1, 'h')",
            rusqlite::params![
                format!("rcp_{decision_id}_{ts}"),
                ts,
                step,
                decision_id,
                verdict
            ],
        )?;
        Ok(())
    }

    #[test]
    fn an_ask_reports_how_its_approval_ended() -> Result<(), Error> {
        let s = Store::open_in_memory()?;
        decision(&s, "dec_a", 10, "ask")?;
        step(&s, "dec_a", 11, "requested", None)?;
        step(&s, "dec_a", 12, "answered", Some("approved"))?;
        step(&s, "dec_a", 13, "used", Some("approved"))?;
        decision(&s, "dec_b", 20, "ask")?;
        step(&s, "dec_b", 21, "requested", None)?;
        step(&s, "dec_b", 22, "timed_out", None)?;
        decision(&s, "dec_c", 30, "block")?;
        s.conn().execute(
            "INSERT INTO integrity_events (id, ts, kind, agent, session_id, detail, receipt_hash)
             VALUES ('int_1', 25, 'pause', NULL, 's', 'paused for 1m', 'h'),
                    ('int_2', 26, 'hook_removed', 'claude-code', NULL, 'settings.json', 'h')",
            [],
        )?;

        let got = session_decisions(s.conn(), "s")?;
        let ids: Vec<&str> = got.decisions.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, ["dec_a", "dec_b", "dec_c"]);
        let a = got.decisions[0]
            .approval
            .clone()
            .unwrap_or_else(|| panic!("approval"));
        assert_eq!(
            (
                a.step.as_str(),
                a.verdict.as_deref(),
                a.scope.as_deref(),
                a.channel.as_deref()
            ),
            ("used", Some("approved"), Some("once"), Some("ui"))
        );
        let b = got.decisions[1]
            .approval
            .clone()
            .unwrap_or_else(|| panic!("approval"));
        assert_eq!((b.step.as_str(), b.verdict.as_deref()), ("timed_out", None));
        assert!(got.decisions[2].approval.is_none());
        assert_eq!(got.decisions[0].rules[0].id, "supply-chain.publish");
        assert_eq!(got.integrity.len(), 1, "only the session's own");

        let recent = recent_integrity(s.conn(), 10)?;
        let kinds: Vec<&str> = recent.iter().map(|i| i.kind.as_str()).collect();
        assert_eq!(kinds, ["hook_removed", "pause"], "newest first");
        Ok(())
    }
}
