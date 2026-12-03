//! Causal chains: which earlier events led to an event.
//!
//! An agent acts on what is in its context. For any event (typically a risky
//! one), the chain lists, oldest first:
//! - the user prompt that started the turn;
//! - the outside content the agent read in that turn (tool results, file
//!   reads, web fetches; AgentTrace's *contextual* surface), with inputs
//!   flagged as possible prompt injection marked as such;
//! - inputs flagged as possible prompt injection in *earlier* turns (they
//!   stay in the agent's context);
//! - the reasoning or reply right before the action;
//! - for a tool result, its call; for subagent activity, the launch;
//! - the event itself.
//!
//! The chain is derived from stored links (parent ids, tool-use ids) and
//! order within the session, so it is always consistent with the data. It
//! shows what the agent could have acted on; it cannot prove which input
//! actually caused a decision.

use serde::Serialize;

use crate::model::EventKind;
use crate::trace::{Surface, surface_of};

/// What the chain builder needs to know about each event of a session.
#[derive(Debug, Clone)]
pub struct Node {
    pub id: String,
    pub kind: EventKind,
    pub parent_id: Option<String>,
    pub agent_id: Option<String>,
    /// Rule ids of the event's findings.
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// The user prompt that started the turn.
    Prompt,
    /// Outside content the agent read in this turn.
    Context,
    /// Outside content flagged as possible prompt injection.
    Injection,
    /// The request that brought flagged content in (a web fetch, a file
    /// read, an MCP call).
    Source,
    /// The agent's reasoning or reply right before the event.
    Reasoning,
    /// The call a result belongs to, or the subagent launch.
    Parent,
    /// Where a secret this event sent was first seen.
    SecretSource,
    /// The event the chain was built for.
    Target,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub event_id: String,
    pub relation: Relation,
    /// Why this step is in the chain, in one sentence.
    pub why: String,
}

/// How many plain context inputs of the turn to include (injection-flagged
/// ones are always included).
pub const MAX_CONTEXT: usize = 8;
const MAX_EARLIER_INJECTION: usize = 5;

fn is_injection(n: &Node) -> bool {
    n.rules.iter().any(|r| r.starts_with("injection."))
}

/// Outside content lives in tool results (the content of a web fetch, a
/// file read or an MCP call), not in the calls themselves.
fn is_input(n: &Node) -> bool {
    surface_of(n.kind) == Surface::Contextual && n.kind == EventKind::ToolResult
}

/// Build the chain for `nodes[target]`. `nodes` are one session's events in
/// display order `(timestamp, seq)`.
pub fn build(nodes: &[Node], target: usize) -> Vec<Step> {
    let Some(t) = nodes.get(target) else {
        return Vec::new();
    };
    let by_id = |id: &str| nodes[..target].iter().position(|n| n.id == id);
    let mut picked: Vec<(usize, Relation, String)> = Vec::new();

    // The parent: a result's call, or a subagent's launch (walking up).
    let mut launch: Option<usize> = None;
    if let Some(p) = t.parent_id.as_deref().and_then(by_id) {
        let why = if t.kind == EventKind::ToolResult {
            "The call this result belongs to."
        } else {
            "The subagent launch this event ran under."
        };
        picked.push((p, Relation::Parent, why.into()));
        if nodes[p].kind == EventKind::Subagent {
            launch = Some(p);
        }
    }
    if launch.is_none() && t.agent_id.is_some() {
        // A subagent event without a direct parent: find the launch through
        // any earlier event of the same subagent.
        launch = nodes[..target]
            .iter()
            .filter(|n| n.agent_id == t.agent_id)
            .find_map(|n| n.parent_id.as_deref().and_then(by_id))
            .filter(|&i| nodes[i].kind == EventKind::Subagent);
        if let Some(l) = launch {
            picked.push((
                l,
                Relation::Parent,
                "The subagent launch this event ran under.".into(),
            ));
        }
    }

    // The turn: since the last user prompt of the main agent (for subagent
    // events, the turn of the launch). Subagent work inside the turn counts:
    // its results flow back into the main context.
    let anchor = launch.unwrap_or(target);
    let turn_start = nodes[..anchor]
        .iter()
        .rposition(|n| n.kind == EventKind::UserPrompt && n.agent_id.is_none());
    if let Some(p) = turn_start {
        picked.push((
            p,
            Relation::Prompt,
            "The user prompt that started this turn.".into(),
        ));
    }
    let from = turn_start.map_or(0, |p| p + 1);
    // The agent's own view: the same agent's events, plus (for the main
    // agent) what subagents returned through their launch calls' results.
    let same_context =
        |n: &Node| n.agent_id == t.agent_id || (t.agent_id.is_some() && n.agent_id.is_none());

    let mut plain: Vec<usize> = Vec::new();
    for (i, n) in nodes.iter().enumerate().take(target).skip(from) {
        if !is_input(n) || picked.iter().any(|(j, ..)| *j == i) {
            continue;
        }
        if t.agent_id.is_some() && n.agent_id.is_none() && i < anchor {
            // Main-agent inputs before the launch are the turn's context.
        } else if !same_context(n) {
            continue;
        }
        if is_injection(n) {
            picked.push((
                i,
                Relation::Injection,
                "Outside content read in this turn that looks like it tries to instruct the agent (heuristic).".into(),
            ));
        } else {
            plain.push(i);
        }
    }
    for &i in plain.iter().rev().take(MAX_CONTEXT) {
        picked.push((
            i,
            Relation::Context,
            "Outside content the agent read earlier in this turn.".into(),
        ));
    }

    // Injection-flagged inputs from earlier turns stay in the context.
    let earlier: Vec<usize> = (0..from)
        .rev()
        .filter(|&i| is_input(&nodes[i]) && is_injection(&nodes[i]))
        .take(MAX_EARLIER_INJECTION)
        .collect();
    for i in earlier {
        picked.push((
            i,
            Relation::Injection,
            "Outside content from an earlier turn that looks like it tries to instruct the agent (heuristic); it may still be in the agent's context.".into(),
        ));
    }

    // The reasoning right before the action (same agent).
    let before = if t.kind == EventKind::ToolResult {
        picked
            .iter()
            .find(|(_, r, _)| *r == Relation::Parent)
            .map_or(target, |(p, ..)| *p)
    } else {
        target
    };
    if let Some(r) = nodes[from.min(before)..before]
        .iter()
        .rposition(|n| {
            matches!(n.kind, EventKind::Thinking | EventKind::AssistantMessage)
                && n.agent_id == t.agent_id
        })
        .map(|k| k + from.min(before))
    {
        picked.push((
            r,
            Relation::Reasoning,
            "The agent's reasoning or reply just before this.".into(),
        ));
    }

    // Where flagged content came from: the call of each injection result.
    let sources: Vec<usize> = picked
        .iter()
        .filter(|(_, r, _)| *r == Relation::Injection)
        .filter_map(|(i, ..)| nodes[*i].parent_id.as_deref().and_then(by_id))
        .collect();
    for s in sources {
        picked.push((
            s,
            Relation::Source,
            "The request that brought in the flagged content.".into(),
        ));
    }

    picked.sort_by_key(|(i, ..)| *i);
    picked.dedup_by_key(|(i, ..)| *i);
    let mut steps: Vec<Step> = picked
        .into_iter()
        .map(|(i, relation, why)| Step {
            event_id: nodes[i].id.clone(),
            relation,
            why,
        })
        .collect();
    steps.push(Step {
        event_id: t.id.clone(),
        relation: Relation::Target,
        why: "The event being investigated.".into(),
    });
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use EventKind as K;

    fn n(id: &str, kind: EventKind) -> Node {
        Node {
            id: id.into(),
            kind,
            parent_id: None,
            agent_id: None,
            rules: Vec::new(),
        }
    }

    fn rel(steps: &[Step]) -> Vec<(String, Relation)> {
        steps
            .iter()
            .map(|s| (s.event_id.clone(), s.relation))
            .collect()
    }

    /// web fetch → injected text → risky command.
    fn injection_session() -> Vec<Node> {
        let mut fetch_res = n("fetch-res", K::ToolResult);
        fetch_res.parent_id = Some("fetch".into());
        fetch_res.rules = vec!["injection.instructions-in-output".into()];
        let mut ls_res = n("ls-res", K::ToolResult);
        ls_res.parent_id = Some("ls".into());
        let mut bash = n("bash", K::ShellCommand);
        bash.rules = vec!["rce.pipe-to-shell".into()];
        let mut bash_res = n("bash-res", K::ToolResult);
        bash_res.parent_id = Some("bash".into());
        vec![
            n("old-prompt", K::UserPrompt),
            n("old-reply", K::AssistantMessage),
            n("prompt", K::UserPrompt),
            n("fetch", K::WebFetch),
            fetch_res,
            n("ls", K::ShellCommand),
            ls_res,
            n("think", K::Thinking),
            bash,
            bash_res,
        ]
    }

    #[test]
    fn risky_command_traces_back_to_the_injected_input() {
        let s = injection_session();
        let steps = build(&s, 8);
        assert_eq!(
            rel(&steps),
            [
                ("prompt".into(), Relation::Prompt),
                ("fetch".into(), Relation::Source),
                ("fetch-res".into(), Relation::Injection),
                ("ls-res".into(), Relation::Context),
                ("think".into(), Relation::Reasoning),
                ("bash".into(), Relation::Target),
            ]
        );
        // Nothing from the previous turn without a finding.
        assert!(!steps.iter().any(|s| s.event_id.starts_with("old-")));
    }

    #[test]
    fn a_result_includes_its_call() {
        let s = injection_session();
        let steps = build(&s, 9);
        assert!(rel(&steps).contains(&("bash".into(), Relation::Parent)));
        assert_eq!(steps.last().map(|s| s.relation), Some(Relation::Target));
        assert!(rel(&steps).contains(&("fetch-res".into(), Relation::Injection)));
    }

    #[test]
    fn injection_in_an_earlier_turn_is_still_listed() {
        let mut s = injection_session();
        s.push(n("next-prompt", K::UserPrompt));
        s.push(n("rm", K::ShellCommand));
        let steps = build(&s, 11);
        assert_eq!(
            rel(&steps),
            [
                ("fetch".into(), Relation::Source),
                ("fetch-res".into(), Relation::Injection),
                ("next-prompt".into(), Relation::Prompt),
                ("rm".into(), Relation::Target),
            ]
        );
    }

    #[test]
    fn subagent_events_link_to_their_launch_and_its_turn() {
        let mut sub_fetch_res = n("s-fetch-res", K::ToolResult);
        sub_fetch_res.agent_id = Some("a1".into());
        sub_fetch_res.parent_id = Some("s-fetch".into());
        sub_fetch_res.rules = vec!["injection.x".into()];
        let mut sub_fetch = n("s-fetch", K::WebFetch);
        sub_fetch.agent_id = Some("a1".into());
        sub_fetch.parent_id = Some("launch".into());
        let mut sub_cmd = n("s-cmd", K::ShellCommand);
        sub_cmd.agent_id = Some("a1".into());
        let s = vec![
            n("prompt", K::UserPrompt),
            n("launch", K::Subagent),
            sub_fetch,
            sub_fetch_res,
            sub_cmd,
        ];
        let steps = build(&s, 4);
        assert_eq!(
            rel(&steps),
            [
                ("prompt".into(), Relation::Prompt),
                ("launch".into(), Relation::Parent),
                ("s-fetch".into(), Relation::Source),
                ("s-fetch-res".into(), Relation::Injection),
                ("s-cmd".into(), Relation::Target),
            ]
        );
    }

    #[test]
    fn context_is_capped_and_out_of_range_is_empty() {
        let mut s = vec![n("p", K::UserPrompt)];
        for i in 0..20 {
            s.push(n(&format!("r{i}"), K::ToolResult));
        }
        s.push(n("edit", K::FileEdit));
        let steps = build(&s, s.len() - 1);
        let ctx = steps
            .iter()
            .filter(|x| x.relation == Relation::Context)
            .count();
        assert_eq!(ctx, MAX_CONTEXT);
        // The most recent inputs are kept.
        assert!(steps.iter().any(|x| x.event_id == "r19"));
        assert!(build(&s, 999).is_empty());
    }
}
