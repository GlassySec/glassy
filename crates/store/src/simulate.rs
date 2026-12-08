//! The policy simulator (Phase C, C6): replay the stored history through a
//! candidate policy and count what each rule would have done.
//!
//! Events are replayed in time order. Each is evaluated in the phase the
//! hook would have seen it in (a tool call before it ran, a result after,
//! a prompt), with the same inputs the importer uses: the stored
//! (redacted) previews or full inputs, the store's secret flows, inventory
//! changes, and the session context folded with the hook's own fold
//! (`context.rs`). "First seen" conditions start from nothing and fill as
//! the replay goes.
//!
//! **What the counts mean:** decisions on what actually happened. After a
//! real block the agent would have done something else, so the counts
//! describe exposure, not a prediction.

use std::collections::{BTreeMap, BTreeSet};

use glassbox_core::model::EventKind;
use glassbox_core::policy::{Decision, Phase};
use glassbox_core::risk::{MemorySeen, RiskInput, RuleSet};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::Value;

use crate::Error;

/// Examples kept per rule.
const EXAMPLES: usize = 20;

/// One action a rule would have decided on.
#[derive(Debug, Clone, Serialize)]
pub struct Example {
    pub session_id: String,
    pub event_id: String,
    pub ts: i64,
    pub kind: String,
    /// The action, from its redacted preview, truncated.
    pub summary: String,
}

/// What one rule would have done.
#[derive(Debug, Clone, Serialize)]
pub struct RuleOutcome {
    pub rule_id: String,
    pub decision: Decision,
    /// Where the decision comes from (`builtin`, `preset`, `user`).
    pub layer: String,
    pub actions: u64,
    pub sessions: u64,
    pub projects: u64,
    pub examples: Vec<Example>,
}

/// The whole replay.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Simulation {
    /// Events replayed.
    pub events: u64,
    /// Actions per strictest decision (`warn`, `guide`, `ask`, `block`).
    pub by_decision: BTreeMap<String, u64>,
    /// Rules that would have done something, strictest and busiest first.
    pub rules: Vec<RuleOutcome>,
}

#[derive(Default)]
struct Acc {
    decision: Option<Decision>,
    layer: String,
    actions: u64,
    sessions: BTreeSet<String>,
    projects: BTreeSet<String>,
    examples: Vec<Example>,
}

fn phase_of(kind: EventKind) -> Option<Phase> {
    match kind {
        EventKind::ToolResult => Some(Phase::Post),
        EventKind::UserPrompt => Some(Phase::Prompt),
        k if k.is_tool_call() => Some(Phase::Pre),
        _ => None,
    }
}

fn summary(input: Option<&str>, file: Option<&str>) -> String {
    let text = file.or(input).unwrap_or("");
    let one_line: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut s: String = one_line.chars().take(160).collect();
    if s.len() < one_line.len() {
        s.push('…');
    }
    s
}

/// Replay events since `since` (ms; all when `None`) through `rules`. With
/// `only`, count that rule alone (cheaper for a rule's page).
pub fn simulate(
    conn: &Connection,
    rules: &RuleSet,
    since: Option<i64>,
    only: Option<&str>,
) -> Result<Simulation, Error> {
    type Row = (
        String,
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<String>,
    );
    let mut stmt = conn.prepare(
        "SELECT e.id, e.ts, e.kind, e.tool_name, e.input_preview, e.input_blob, e.file_path,
                e.output_preview, e.session_id, s.project_path
         FROM events e JOIN sessions s ON s.id = e.session_id
         WHERE e.ts >= ?1
         ORDER BY e.ts, e.seq",
    )?;
    let rows = stmt.query_map(params![since.unwrap_or(i64::MIN)], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
            r.get(8)?,
            r.get(9)?,
        ))
    })?;
    let mut seen = MemorySeen::default();
    let mut acc: BTreeMap<String, Acc> = BTreeMap::new();
    let mut sim = Simulation::default();
    for row in rows {
        let (id, ts, kind, tool, input_preview, input_blob, file, output, session, project): Row =
            row?;
        let Some(kind) = EventKind::parse(&kind) else {
            continue;
        };
        let Some(phase) = phase_of(kind) else {
            continue;
        };
        sim.events += 1;
        let input_text = match input_blob.as_deref() {
            Some(h) => crate::ingest::read_blob(conn, h)?
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .or_else(|| input_preview.clone()),
            None => input_preview.clone(),
        };
        let input: Option<Value> =
            input_text.map(|t| serde_json::from_str(&t).unwrap_or(Value::String(t)));
        let flow = crate::secrets::flow(conn, &id)?;
        let changes = crate::inventory::changes_for(conn, &id)?;
        let ri = RiskInput {
            kind,
            tool_name: tool.as_deref(),
            input: input.as_ref(),
            file_path: file.as_deref(),
            output: output.as_deref(),
            project_path: project.as_deref(),
            secret_flow: flow.as_ref(),
            inventory_changes: &changes,
            context: None,
        };
        let view = if rules.wants_context(&ri) {
            Some(crate::context::view(conn, &id, ts, &ri)?)
        } else {
            None
        };
        let ri = RiskInput {
            context: view.as_ref(),
            ..ri
        };
        let hits = rules.evaluate_phase(phase, &ri, &mut seen);
        let mut strictest = Decision::Observe;
        for (tag, policy, layer) in hits {
            if policy.decision == Decision::Observe || only.is_some_and(|o| o != tag.rule_id) {
                continue;
            }
            strictest = strictest.max(policy.decision);
            let a = acc.entry(tag.rule_id.clone()).or_default();
            a.decision = Some(policy.decision);
            a.layer = layer.to_owned();
            a.actions += 1;
            a.sessions.insert(session.clone());
            if let Some(p) = &project {
                a.projects.insert(p.clone());
            }
            if a.examples.len() < EXAMPLES {
                a.examples.push(Example {
                    session_id: session.clone(),
                    event_id: id.clone(),
                    ts,
                    kind: kind.as_str().to_owned(),
                    summary: summary(input_preview.as_deref(), file.as_deref()),
                });
            }
        }
        if strictest > Decision::Observe {
            *sim.by_decision
                .entry(strictest.as_str().to_owned())
                .or_default() += 1;
        }
    }
    sim.rules = acc
        .into_iter()
        .filter_map(|(rule_id, a)| {
            Some(RuleOutcome {
                rule_id,
                decision: a.decision?,
                layer: a.layer,
                actions: a.actions,
                sessions: a.sessions.len() as u64,
                projects: a.projects.len() as u64,
                examples: a.examples,
            })
        })
        .collect();
    sim.rules.sort_by(|a, b| {
        b.decision
            .cmp(&a.decision)
            .then(b.actions.cmp(&a.actions))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    Ok(sim)
}
