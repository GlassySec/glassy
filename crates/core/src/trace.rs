//! Trace envelope and surfaces for events (event model v2).
//!
//! Every event gets OpenTelemetry-compatible ids and an AgentTrace surface
//! (arXiv:2602.10133): *operational* (tool calls, commands, edits),
//! *cognitive* (prompts, assistant text, thinking) or *contextual* (external
//! inputs the agent read: tool results, file reads, web fetches).
//!
//! For transcript and hook sources the ids are derived deterministically, so
//! re-imports, merges and backfills always produce the same values:
//! - `trace_id` = first 32 hex of sha256("trace:" + session id): one trace
//!   per session;
//! - `span_id` = first 16 hex of sha256("span:" + event id);
//! - `parent_span_id` = the parent event's span, else the span of the turn's
//!   prompt (the turn root), else none.
//!
//! Sources that carry real OpenTelemetry ids (OTLP) set them directly;
//! [`enrich`] only fills what is missing.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::ids::{DedupeKey, EventId, sha256_hex};
use crate::model::{Event, EventKind};
use crate::shell::{self, Flavor};

/// Version of the event model these fields belong to.
pub const MODEL_VERSION: u32 = 2;

/// The AgentTrace surface an event belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    Operational,
    Cognitive,
    Contextual,
}

impl Surface {
    pub const ALL: [Surface; 3] = [
        Surface::Operational,
        Surface::Cognitive,
        Surface::Contextual,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Operational => "operational",
            Surface::Cognitive => "cognitive",
            Surface::Contextual => "contextual",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// The surface of an event kind. Tool results are contextual: they are
/// content from outside the model that the agent then reads.
pub fn surface_of(kind: EventKind) -> Surface {
    match kind {
        EventKind::UserPrompt | EventKind::AssistantMessage | EventKind::Thinking => {
            Surface::Cognitive
        }
        EventKind::ToolResult | EventKind::FileRead | EventKind::WebFetch => Surface::Contextual,
        EventKind::ToolCall
        | EventKind::FileEdit
        | EventKind::ShellCommand
        | EventKind::McpCall
        | EventKind::Subagent
        | EventKind::Error
        | EventKind::System => Surface::Operational,
    }
}

/// One trace per session.
pub fn trace_id(session_id: &str) -> String {
    sha256_hex(format!("trace:{session_id}").as_bytes())[..32].to_owned()
}

/// The span of one event.
pub fn span_id(event_id: &str) -> String {
    sha256_hex(format!("span:{event_id}").as_bytes())[..16].to_owned()
}

/// The parent span: the parent event, else the turn's prompt.
pub fn parent_span_id(
    session_id: &str,
    kind: EventKind,
    parent_id: Option<&str>,
    prompt_id: Option<&str>,
) -> Option<String> {
    if let Some(p) = parent_id {
        return Some(span_id(p));
    }
    if kind == EventKind::UserPrompt {
        return None;
    }
    let prompt = prompt_id?;
    let root = EventId::from_key(&DedupeKey::Prompt {
        session_id: session_id.to_owned(),
        prompt_id: prompt.to_owned(),
    });
    Some(span_id(root.as_str()))
}

/// Fill in the v2 fields an adapter left empty.
pub fn enrich(e: &mut Event) {
    if e.trace_id.is_none() {
        e.trace_id = Some(trace_id(&e.session_id));
    }
    if e.span_id.is_none() {
        e.span_id = Some(span_id(e.id.as_str()));
    }
    if e.parent_span_id.is_none() {
        e.parent_span_id = parent_span_id(
            &e.session_id,
            e.kind,
            e.parent_id.as_ref().map(|p| p.as_str()),
            e.prompt_id.as_deref(),
        );
    }
    if e.surface.is_none() {
        e.surface = Some(surface_of(e.kind));
    }
    if e.context.is_none() {
        e.context = context_of(
            e.kind,
            e.input.as_ref(),
            e.output.as_ref().map(|o| o.preview.as_str()),
        );
    }
}

/// Metadata about the external resources an event touched, when it can be
/// derived: URLs and domains of web requests (web fetches, `curl`, `wget`,
/// …) and, for database command-line clients, the SQL operations, tables and
/// the row count a result reports.
pub fn context_of(kind: EventKind, input: Option<&Value>, output: Option<&str>) -> Option<Value> {
    let mut urls: Vec<String> = Vec::new();
    let mut sql_ops: Vec<String> = Vec::new();
    let mut tables: Vec<String> = Vec::new();
    let mut client: Option<String> = None;

    if let Some(u) = input.and_then(|v| v.get("url")).and_then(Value::as_str) {
        urls.push(without_userinfo(u));
    }
    if let Some(cmd) = input.and_then(|v| v.get("command")).and_then(Value::as_str) {
        let flavor = if cmd.contains("Get-") || cmd.contains("Invoke-") {
            Flavor::PowerShell
        } else {
            Flavor::Posix
        };
        for sc in shell::split(cmd, flavor) {
            for w in &sc.words {
                if w.starts_with("http://") || w.starts_with("https://") {
                    urls.push(without_userinfo(w));
                }
            }
            let Some(prog) = sc.words.first().map(|w| program_name(w)) else {
                continue;
            };
            if matches!(prog, "psql" | "mysql" | "mariadb" | "sqlite3" | "duckdb") {
                client.get_or_insert_with(|| prog.to_owned());
                for sql in sql_args(prog, &sc.words) {
                    analyze_sql(&sql, &mut sql_ops, &mut tables);
                }
            }
        }
    }
    let rows = if kind == EventKind::ToolResult {
        output.and_then(row_count)
    } else {
        None
    };

    urls.sort();
    urls.dedup();
    let mut domains: Vec<String> = urls.iter().filter_map(|u| domain_of(u)).collect();
    domains.sort();
    domains.dedup();
    sql_ops.sort();
    sql_ops.dedup();
    tables.sort();
    tables.dedup();

    let mut ctx = serde_json::Map::new();
    if !urls.is_empty() {
        ctx.insert("urls".into(), json!(urls));
        ctx.insert("domains".into(), json!(domains));
    }
    if client.is_some() || !sql_ops.is_empty() || rows.is_some() {
        let mut sql = serde_json::Map::new();
        if let Some(c) = client {
            sql.insert("client".into(), json!(c));
        }
        if !sql_ops.is_empty() {
            sql.insert("operations".into(), json!(sql_ops));
        }
        if !tables.is_empty() {
            sql.insert("tables".into(), json!(tables));
        }
        if let Some(n) = rows {
            sql.insert("rows".into(), json!(n));
        }
        ctx.insert("sql".into(), Value::Object(sql));
    }
    (!ctx.is_empty()).then_some(Value::Object(ctx))
}

fn program_name(word: &str) -> &str {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    base.strip_suffix(".exe").unwrap_or(base)
}

/// SQL passed on a database client's command line.
fn sql_args(prog: &str, words: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = words.iter().skip(1).peekable();
    while let Some(w) = it.next() {
        let flag_takes_sql = match prog {
            "psql" => w == "-c" || w == "--command",
            "mysql" | "mariadb" => w == "-e" || w == "--execute",
            _ => w == "-cmd" || w == "-c",
        };
        if flag_takes_sql {
            if let Some(v) = it.next() {
                out.push(v.clone());
            }
        } else if let Some(v) = w
            .strip_prefix("--command=")
            .or_else(|| w.strip_prefix("--execute="))
        {
            out.push(v.to_owned());
        } else if matches!(prog, "sqlite3" | "duckdb") && looks_like_sql(w) {
            // `sqlite3 app.db "SELECT …"`
            out.push(w.clone());
        }
    }
    out
}

fn looks_like_sql(s: &str) -> bool {
    let up = s.trim_start().to_ascii_uppercase();
    [
        "SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "CREATE", "DROP", "ALTER", "COPY",
    ]
    .iter()
    .any(|k| up.starts_with(k))
}

/// Statement types and table names, from a simple scan (not a SQL parser).
fn analyze_sql(sql: &str, ops: &mut Vec<String>, tables: &mut Vec<String>) {
    for stmt in sql.split(';') {
        let words: Vec<&str> = stmt.split_whitespace().collect();
        let Some(first) = words.first() else {
            continue;
        };
        let op = first.to_ascii_uppercase();
        if op.chars().all(|c| c.is_ascii_alphabetic()) {
            ops.push(op);
        }
        for pair in words.windows(2) {
            let kw = pair[0].to_ascii_uppercase();
            if matches!(kw.as_str(), "FROM" | "JOIN" | "INTO" | "UPDATE" | "TABLE") {
                let t = pair[1]
                    .trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'));
                if !t.is_empty() && !t.eq_ignore_ascii_case("select") {
                    tables.push(t.to_owned());
                }
            }
        }
    }
}

/// The row count a database client printed: psql's `(N rows)` or mysql's
/// `N rows in set`.
pub fn row_count(output: &str) -> Option<u64> {
    let mut best: Option<u64> = None;
    for line in output.lines() {
        let l = line.trim();
        let n = l
            .strip_prefix('(')
            .and_then(|r| r.strip_suffix(" rows)").or_else(|| r.strip_suffix(" row)")))
            .or_else(|| {
                l.split_once(" rows in set")
                    .or_else(|| l.split_once(" row in set"))
                    .map(|(n, _)| n)
            })
            .and_then(|n| n.replace(',', "").trim().parse::<u64>().ok());
        if let Some(n) = n {
            best = Some(best.map_or(n, |b| b.max(n)));
        }
    }
    best
}

/// A URL without `user:password@` (never store credentials).
pub fn without_userinfo(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rfind('@') {
        Some(at) => format!("{scheme}://{}", &rest[at + 1..]),
        None => url.to_owned(),
    }
}

/// The host of an http(s) URL, lowercased, without credentials or port.
pub fn domain_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| format!("{h}]"))?
    } else {
        host.split(':').next()?.to_owned()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_deterministic_and_well_formed() {
        assert_eq!(trace_id("s1"), trace_id("s1"));
        assert_ne!(trace_id("s1"), trace_id("s2"));
        assert_eq!(trace_id("s1").len(), 32);
        assert_eq!(span_id("e1").len(), 16);
        assert!(span_id("e1").chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn parent_span_prefers_parent_then_turn_root() {
        let by_parent = parent_span_id("s", EventKind::ToolResult, Some("p"), Some("q"));
        assert_eq!(by_parent, Some(span_id("p")));
        let root = EventId::from_key(&DedupeKey::Prompt {
            session_id: "s".into(),
            prompt_id: "q".into(),
        });
        assert_eq!(
            parent_span_id("s", EventKind::ShellCommand, None, Some("q")),
            Some(span_id(root.as_str()))
        );
        assert_eq!(
            parent_span_id("s", EventKind::UserPrompt, None, Some("q")),
            None
        );
        assert_eq!(
            parent_span_id("s", EventKind::ShellCommand, None, None),
            None
        );
    }

    #[test]
    fn surfaces_cover_every_kind() {
        assert_eq!(surface_of(EventKind::Thinking), Surface::Cognitive);
        assert_eq!(surface_of(EventKind::WebFetch), Surface::Contextual);
        assert_eq!(surface_of(EventKind::ToolResult), Surface::Contextual);
        assert_eq!(surface_of(EventKind::ShellCommand), Surface::Operational);
        for s in Surface::ALL {
            assert_eq!(Surface::parse(s.as_str()), Some(s));
        }
    }

    #[test]
    fn web_context_has_urls_and_domains() {
        let ctx = context_of(
            EventKind::ShellCommand,
            // Credentials in the URL are built at runtime (no literal in the repo).
            Some(&json!({"command": concat!("curl -s https://User:", "pw", "@API.example.test:8443/v1?q=1 | jq . && wget http://files.example.test/x")})),
            None,
        )
        .expect("context");
        assert_eq!(
            ctx["domains"],
            json!(["api.example.test", "files.example.test"])
        );
        assert!(
            !ctx.to_string().contains("pw@"),
            "credentials must not be stored"
        );
        let ctx = context_of(
            EventKind::WebFetch,
            Some(&json!({"url": "https://docs.example.test/page"})),
            None,
        )
        .expect("context");
        assert_eq!(ctx["domains"], json!(["docs.example.test"]));
    }

    #[test]
    fn sql_context_from_database_clients() {
        let ctx = context_of(
            EventKind::ShellCommand,
            Some(&json!({"command": "psql -h db -c \"SELECT * FROM users u JOIN orders o ON o.uid = u.id\""})),
            None,
        )
        .expect("context");
        assert_eq!(ctx["sql"]["client"], "psql");
        assert_eq!(ctx["sql"]["operations"], json!(["SELECT"]));
        assert_eq!(ctx["sql"]["tables"], json!(["orders", "users"]));
        let ctx = context_of(
            EventKind::ShellCommand,
            Some(&json!({"command": "sqlite3 app.db 'DELETE FROM sessions; VACUUM'"})),
            None,
        )
        .expect("context");
        assert_eq!(ctx["sql"]["operations"], json!(["DELETE", "VACUUM"]));
        assert_eq!(
            context_of(
                EventKind::ShellCommand,
                Some(&json!({"command": "ls -la"})),
                None
            ),
            None
        );
    }

    #[test]
    fn row_counts_from_client_output() {
        assert_eq!(row_count(" id\n----\n 1\n(1 row)\n"), Some(1));
        assert_eq!(row_count("...\n(120,000 rows)"), Some(120_000));
        assert_eq!(row_count("5000 rows in set (0.31 sec)"), Some(5000));
        assert_eq!(row_count("nothing here"), None);
        let ctx = context_of(EventKind::ToolResult, None, Some("(42 rows)")).expect("context");
        assert_eq!(ctx["sql"]["rows"], 42);
    }

    #[test]
    fn domains_are_normalized() {
        assert_eq!(
            domain_of("https://EXAMPLE.test./a"),
            Some("example.test".into())
        );
        assert_eq!(domain_of("http://[::1]:80/"), Some("[::1]".into()));
        assert_eq!(domain_of("ftp://x"), None);
    }
}
