//! Full-text search over redacted previews (FTS5, trigram tokenizer).
//!
//! Query language (`docs/api.md`): free-text terms (3+ characters, matched
//! as substrings, all required; `"quoted phrases"` allowed) plus filters:
//! `tool:` (glob with `*`), `kind:`, `path:`, `risk:` (`any`, a level such
//! as `high` meaning "at least", or a rule-id prefix), `project:`,
//! `session:`, `after:` and `before:` (RFC 3339 or `YYYY-MM-DD`, UTC).

use crate::db::{Db, Dialect, Value as DbValue};
use glassbox_core::Severity;
use glassbox_core::time::parse_rfc3339_ms;
use rusqlite::Connection;
use serde::Serialize;

use crate::Error;

/// Bump to rebuild every FTS row on the next start.
pub(crate) const FTS_VERSION: u32 = 2;

/// Highlight markers inside `snippet()` output. Private-use characters,
/// stripped from indexed text so content can't forge them.
const HIT_OPEN: char = '\u{E000}';
const HIT_CLOSE: char = '\u{E001}';

/// The indexed text of an event: only redacted preview columns.
const BODY_SQL: &str = "replace(replace(concat_ws(char(10), tool_name, file_path, text_preview,
    input_preview, output_preview), char(57344), ' '), char(57345), ' ')";

/// (Re)index one event.
///
/// The event's index row is found through `events.fts_rowid`, never by
/// `event_id` (an UNINDEXED column: looking it up scans the whole index,
/// which made imports quadratic).
pub(crate) fn index_event(conn: &Connection, event_id: &str) -> Result<(), Error> {
    use rusqlite::OptionalExtension as _;
    let old: Option<i64> = conn
        .prepare_cached("SELECT fts_rowid FROM events WHERE id = ?1")?
        .query_row([event_id], |r| r.get(0))
        .optional()?
        .flatten();
    if let Some(rowid) = old {
        conn.prepare_cached("DELETE FROM events_fts WHERE rowid = ?1")?
            .execute([rowid])?;
    }
    let inserted = conn
        .prepare_cached(&format!(
            "INSERT INTO events_fts (event_id, session_id, body) SELECT id, session_id, {BODY_SQL} FROM events WHERE id = ?1"
        ))?
        .execute([event_id])?;
    if inserted == 1 {
        conn.prepare_cached("UPDATE events SET fts_rowid = last_insert_rowid() WHERE id = ?1")?
            .execute([event_id])?;
    }
    Ok(())
}

/// Rebuild the whole index (after redaction changes, or to backfill). Index
/// rows reuse each event's rowid, recorded in `events.fts_rowid`.
pub(crate) fn rebuild(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch(&format!(
        "DELETE FROM events_fts;
         INSERT INTO events_fts (rowid, event_id, session_id, body)
           SELECT rowid, id, session_id, {BODY_SQL} FROM events;
         UPDATE events SET fts_rowid = rowid;"
    ))?;
    Ok(())
}

/// A query the user typed that can't run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryError(pub String);

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for QueryError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RiskFilter {
    Any,
    AtLeast(Severity),
    Rule(String),
}

/// A parsed search query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pub terms: Vec<String>,
    pub tools: Vec<String>,
    pub kinds: Vec<String>,
    /// AgentTrace surfaces: operational, cognitive, contextual.
    pub surfaces: Vec<String>,
    pub paths: Vec<String>,
    pub risk: Option<RiskFilter>,
    /// Control references or frameworks (`SOC2:CC8.1`, `OWASP-ASI`).
    pub controls: Vec<String>,
    pub projects: Vec<String>,
    pub sessions: Vec<String>,
    pub after: Option<i64>,
    pub before: Option<i64>,
}

/// Split respecting double quotes: `path:"a b" foo` → [`path:a b`, `foo`].
fn tokens(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in q.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

fn kind_alias(v: &str) -> Option<&'static str> {
    let v = v.to_ascii_lowercase();
    Some(match v.as_str() {
        "prompt" | "user_prompt" => "user_prompt",
        "assistant" | "assistant_message" | "message" => "assistant_message",
        "thinking" => "thinking",
        "shell" | "bash" | "command" | "shell_command" => "shell_command",
        "edit" | "write" | "file_edit" => "file_edit",
        "read" | "file_read" => "file_read",
        "mcp" | "mcp_call" => "mcp_call",
        "fetch" | "web" | "web_fetch" => "web_fetch",
        "subagent" | "agent" => "subagent",
        "result" | "output" | "tool_result" => "tool_result",
        "tool" | "tool_call" => "tool_call",
        "error" => "error",
        "system" => "system",
        _ => return None,
    })
}

fn severity(v: &str) -> Option<Severity> {
    Some(match v.to_ascii_lowercase().as_str() {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" | "med" => Severity::Medium,
        "high" => Severity::High,
        "critical" | "crit" => Severity::Critical,
        _ => return None,
    })
}

fn date(v: &str, key: &str) -> Result<i64, QueryError> {
    let full = if v.len() == 10 {
        format!("{v}T00:00:00Z")
    } else {
        v.to_owned()
    };
    parse_rfc3339_ms(&full).ok_or_else(|| {
        QueryError(format!(
            "{key}: expects a date like 2026-01-31 or 2026-01-31T09:00:00Z, got {v:?}"
        ))
    })
}

/// Parse a query string.
pub fn parse(q: &str) -> Result<Query, QueryError> {
    let mut query = Query::default();
    for tok in tokens(q) {
        let (key, value) = match tok.split_once(':') {
            Some((k, v)) if !v.is_empty() => (k.to_ascii_lowercase(), v.to_owned()),
            _ => (String::new(), tok.clone()),
        };
        match key.as_str() {
            "tool" => query.tools.push(value),
            "kind" => query.kinds.push(
                kind_alias(&value)
                    .ok_or_else(|| QueryError(format!("kind: unknown kind {value:?} (try shell, edit, read, prompt, mcp, fetch, result)")))?
                    .to_owned(),
            ),
            "surface" => query.surfaces.push(
                glassbox_core::trace::Surface::parse(&value.to_ascii_lowercase())
                    .ok_or_else(|| QueryError(format!("surface: unknown surface {value:?} (try operational, cognitive or contextual)")))?
                    .as_str()
                    .to_owned(),
            ),
            "path" | "file" => query.paths.push(value),
            "risk" => {
                query.risk = Some(match value.to_ascii_lowercase().as_str() {
                    "any" | "yes" | "true" => RiskFilter::Any,
                    v => match severity(v) {
                        Some(s) => RiskFilter::AtLeast(s),
                        None => RiskFilter::Rule(value),
                    },
                })
            }
            "control" => query.controls.push(value),
            "project" => query.projects.push(value),
            "session" => query.sessions.push(value),
            "after" => query.after = Some(date(&value, "after")?),
            "before" => query.before = Some(date(&value, "before")?),
            _ => {
                if tok.chars().count() < 3 {
                    return Err(QueryError(format!(
                        "search terms need at least 3 characters ({tok:?} is too short)"
                    )));
                }
                query.terms.push(tok);
            }
        }
    }
    if query == Query::default() {
        return Err(QueryError("type something to search for".into()));
    }
    Ok(query)
}

/// One piece of a result snippet; `hit` marks matched text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Segment {
    pub text: String,
    pub hit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub event_id: String,
    pub session_id: String,
    pub ts: i64,
    pub kind: String,
    pub tool_name: Option<String>,
    pub risk_max: Severity,
    pub session_title: Option<String>,
    pub project_path: Option<String>,
    pub snippet: Vec<Segment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Results {
    pub hits: Vec<Hit>,
    /// More results exist past this page.
    pub more: bool,
}

fn segments(s: &str) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut hit = false;
    for c in s.chars() {
        if c == HIT_OPEN || c == HIT_CLOSE {
            if !cur.is_empty() {
                out.push(Segment {
                    text: std::mem::take(&mut cur),
                    hit,
                });
            }
            hit = c == HIT_OPEN;
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(Segment { text: cur, hit });
    }
    out
}

/// `%`/`_`-escaped LIKE pattern containing `v` anywhere.
fn like_contains(v: &str) -> String {
    format!("%{}%", like_escape(v))
}

fn like_escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// The indexed text of an event for backends without FTS5 (Postgres stores
/// it in `events.search_body`): the same columns as [`BODY_SQL`], with the
/// highlight markers stripped.
pub fn search_body(parts: &[Option<&str>]) -> String {
    parts
        .iter()
        .flatten()
        .copied()
        .collect::<Vec<_>>()
        .join("\n")
        .replace([HIT_OPEN, HIT_CLOSE], " ")
}

/// A snippet around the first term found in `body`, with the term marked
/// (backends without FTS5 snippets).
fn snippet_of(body: &str, terms: &[String]) -> String {
    let lower = body.to_lowercase();
    // Lowercasing can change byte lengths for some scripts; fall back to the
    // start of the text if offsets don't line up.
    let found = terms
        .iter()
        .filter_map(|t| lower.find(&t.to_lowercase()).map(|i| (i, t.len())))
        .min_by_key(|(i, _)| *i)
        .filter(|(i, n)| {
            lower.len() == body.len() && body.is_char_boundary(*i) && body.is_char_boundary(i + n)
        });
    let Some((at, n)) = found else {
        return body.chars().take(200).collect();
    };
    let start = body[..at]
        .char_indices()
        .rev()
        .nth(60)
        .map_or(0, |(i, _)| i);
    let end = body[at + n..]
        .char_indices()
        .nth(100)
        .map_or(body.len(), |(i, _)| at + n + i);
    let mut s = String::new();
    if start > 0 {
        s.push('…');
    }
    s.push_str(&body[start..at]);
    s.push(HIT_OPEN);
    s.push_str(&body[at..at + n]);
    s.push(HIT_CLOSE);
    s.push_str(&body[at + n..end]);
    if end < body.len() {
        s.push('…');
    }
    s
}

/// Run a parsed query. Newest first.
pub fn run(db: &dyn Db, q: &Query, limit: i64, offset: i64) -> Result<Results, Error> {
    let pg = db.dialect() == Dialect::Postgres;
    let mut args: Vec<DbValue> = Vec::new();
    let mut arg = |v: DbValue| {
        args.push(v);
        format!("?{}", args.len())
    };
    let mut wheres: Vec<String> = Vec::new();
    let (from, snippet) = if q.terms.is_empty() {
        (
            "events e".to_owned(),
            "substr(COALESCE(e.text_preview, e.input_preview, e.output_preview, e.file_path, ''), 1, 200)".to_owned(),
        )
    } else if pg {
        for t in &q.terms {
            let p = arg(DbValue::Text(like_contains(t)));
            wheres.push(format!("e.search_body LIKE {p} ESCAPE '\\'"));
        }
        ("events e".to_owned(), "e.search_body".to_owned())
    } else {
        let fts = q
            .terms
            .iter()
            .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" AND ");
        let p = arg(DbValue::Text(fts));
        wheres.push(format!("events_fts MATCH {p}"));
        (
            "events_fts JOIN events e ON e.id = events_fts.event_id".to_owned(),
            "snippet(events_fts, 2, char(57344), char(57345), '…', 24)".to_owned(),
        )
    };
    for t in &q.tools {
        let p = arg(DbValue::Text(like_escape(t).replace('*', "%")));
        wheres.push(format!("e.tool_name LIKE {p} ESCAPE '\\'"));
    }
    if !q.kinds.is_empty() {
        let ps: Vec<String> = q
            .kinds
            .iter()
            .map(|k| arg(DbValue::Text(k.clone())))
            .collect();
        wheres.push(format!("e.kind IN ({})", ps.join(",")));
    }
    if !q.surfaces.is_empty() {
        let ps: Vec<String> = q
            .surfaces
            .iter()
            .map(|s| arg(DbValue::Text(s.clone())))
            .collect();
        wheres.push(format!("e.surface IN ({})", ps.join(",")));
    }
    for path in &q.paths {
        let p = arg(DbValue::Text(like_contains(path)));
        wheres.push(format!(
            "(e.file_path LIKE {p} ESCAPE '\\' OR (e.kind = 'shell_command' AND e.input_preview LIKE {p} ESCAPE '\\'))"
        ));
    }
    for c in &q.controls {
        let p = arg(DbValue::Text(c.clone()));
        let pl = arg(DbValue::Text(format!("{}:%", like_escape(c))));
        wheres.push(format!(
            "EXISTS (SELECT 1 FROM risk_tags t, json_each(t.controls) j WHERE t.event_id = e.id AND (j.value = {p} OR j.value LIKE {pl} ESCAPE '\\'))"
        ));
    }
    match &q.risk {
        None => {}
        Some(RiskFilter::Any) => wheres.push("e.risk_max > 0".into()),
        Some(RiskFilter::AtLeast(s)) => {
            let p = arg(DbValue::Int(s.rank()));
            wheres.push(format!("e.risk_max >= {p}"));
        }
        Some(RiskFilter::Rule(r)) => {
            let p = arg(DbValue::Text(format!("{}%", like_escape(r))));
            wheres.push(format!(
                "EXISTS (SELECT 1 FROM risk_tags t WHERE t.event_id = e.id AND t.rule_id LIKE {p} ESCAPE '\\')"
            ));
        }
    }
    for proj in &q.projects {
        let p = arg(DbValue::Text(like_contains(proj)));
        wheres.push(format!("s.project_path LIKE {p} ESCAPE '\\'"));
    }
    for sid in &q.sessions {
        let p = arg(DbValue::Text(format!("{}%", like_escape(sid))));
        wheres.push(format!("e.session_id LIKE {p} ESCAPE '\\'"));
    }
    if let Some(a) = q.after {
        let p = arg(DbValue::Int(a));
        wheres.push(format!("e.ts >= {p}"));
    }
    if let Some(b) = q.before {
        let p = arg(DbValue::Int(b));
        wheres.push(format!("e.ts < {p}"));
    }
    let lim = arg(DbValue::Int(limit + 1));
    let off = arg(DbValue::Int(offset));
    let where_sql = if wheres.is_empty() {
        "1 = 1".to_owned()
    } else {
        wheres.join(" AND ")
    };
    let sql = format!(
        "SELECT e.id, e.session_id, e.ts, e.kind, e.tool_name, e.risk_max, s.title, s.project_path, {snippet}
         FROM {from} JOIN sessions s ON s.id = e.session_id
         WHERE {where_sql}
         ORDER BY e.ts DESC, e.seq DESC
         LIMIT {lim} OFFSET {off}"
    );
    let mut hits: Vec<Hit> = db
        .query(&sql, &args)?
        .iter()
        .map(|r| {
            let raw = r.opt_text(8)?.unwrap_or_default();
            let snippet = if pg && !q.terms.is_empty() {
                snippet_of(&raw, &q.terms)
            } else {
                raw
            };
            Ok(Hit {
                event_id: r.text(0)?,
                session_id: r.text(1)?,
                ts: r.int(2)?,
                kind: r.text(3)?,
                tool_name: r.opt_text(4)?,
                risk_max: Severity::from_rank(r.int(5)?),
                session_title: r.opt_text(6)?,
                project_path: r.opt_text(7)?,
                snippet: segments(&snippet),
            })
        })
        .collect::<Result<_, Error>>()?;
    let more = hits.len() as i64 > limit;
    hits.truncate(usize::try_from(limit).unwrap_or(0));
    Ok(Results { hits, more })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_terms_phrases_and_filters() -> Result<(), QueryError> {
        let q = parse(
            r#"id_rsa "rm -rf" tool:Bash* path:"my dir/.env" risk:high kind:shell after:2026-01-01"#,
        )?;
        assert_eq!(q.terms, ["id_rsa", "rm -rf"]);
        assert_eq!(q.tools, ["Bash*"]);
        assert_eq!(q.paths, ["my dir/.env"]);
        assert_eq!(q.risk, Some(RiskFilter::AtLeast(Severity::High)));
        assert_eq!(q.kinds, ["shell_command"]);
        assert_eq!(q.after, parse_rfc3339_ms("2026-01-01T00:00:00Z"));
        assert_eq!(
            parse("risk:secret-read")?.risk,
            Some(RiskFilter::Rule("secret-read".into()))
        );
        // Unknown keys are just text (URLs contain colons).
        assert_eq!(
            parse("https://example.test")?.terms,
            ["https://example.test"]
        );
        Ok(())
    }

    #[test]
    fn rejects_unusable_queries_with_a_reason() {
        for (q, needle) in [
            ("", "type something"),
            ("ab", "at least 3"),
            ("kind:banana", "unknown kind"),
            ("after:yesterday", "expects a date"),
        ] {
            let err = parse(q).err().map(|e| e.0).unwrap_or_default();
            assert!(err.contains(needle), "{q:?}: {err}");
        }
        assert!(parse("risk:any").is_ok(), "filters alone are a valid query");
    }

    #[test]
    fn snippet_segments() {
        let s = format!("cat ~/.ssh/{HIT_OPEN}id_rsa{HIT_CLOSE} and more");
        assert_eq!(
            segments(&s),
            [
                Segment {
                    text: "cat ~/.ssh/".into(),
                    hit: false
                },
                Segment {
                    text: "id_rsa".into(),
                    hit: true
                },
                Segment {
                    text: " and more".into(),
                    hit: false
                },
            ]
        );
    }
}
