//! Alerts and exports (V1 B6): send an organization's new findings to
//! Slack, a signed webhook, or an OpenTelemetry collector.
//!
//! - **Alerts** (Slack, webhook): findings at or above the destination's
//!   severity, plus every secret exposure and every high-confidence prompt
//!   injection.
//! - **Exports** (OTLP/HTTP JSON logs): every new finding, with its trace
//!   and span ids and control tags.
//!
//! Payloads carry rule, severity, title, the (redacted) explanation, ids and
//! a link, never tool output. Finding text is untrusted: Slack text is
//! escaped so it can't mention `@channel` or disguise links, and lengths are
//! capped. Destinations must be public HTTPS hosts unless the server allows
//! private ones, and redirects are never followed (SSRF).

use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use helmlock_store::sync::NewFinding;
use helmlock_store::team::{Destination, DestinationKind};
use serde_json::{Value, json};

/// Refuse destinations that would let a server admin reach internal
/// services: non-HTTPS URLs, and hosts resolving to loopback, private,
/// link-local or other non-public addresses (unless `allow_private`).
pub fn check_url(url: &str, allow_private: bool) -> Result<(), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "the URL must start with https://".to_owned())?;
    match scheme {
        "https" => {}
        "http" if allow_private => {}
        _ => return Err("the URL must use https://".into()),
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err("the URL needs a host (and no user:password@)".into());
    }
    if allow_private {
        return Ok(());
    }
    let with_port = if authority.rsplit_once(':').is_some_and(|(h, p)| {
        !h.ends_with(']') || authority.starts_with('[') && p.parse::<u16>().is_ok()
    }) && !authority.ends_with(']')
    {
        authority.to_owned()
    } else {
        format!("{authority}:443")
    };
    let addrs: Vec<IpAddr> = with_port
        .to_socket_addrs()
        .map_err(|e| format!("can't resolve the host: {e}"))?
        .map(|a| a.ip())
        .collect();
    if addrs.is_empty() {
        return Err("the host doesn't resolve".into());
    }
    if let Some(ip) = addrs.iter().find(|ip| !is_public(**ip)) {
        return Err(format!(
            "the host resolves to a non-public address ({ip}); allow private destinations on the server to use it"
        ));
    }
    Ok(())
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (CGNAT)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)) // 198.18.0.0/15
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80) // link-local
        }
    }
}

/// Is this finding worth an alert at `min_severity`?
pub fn alertable(f: &NewFinding, min_severity: i64) -> bool {
    f.severity >= min_severity
        || f.rule_id.starts_with("secret-exposure.")
        || (f.rule_id.starts_with("injection.") && f.confidence.as_deref() == Some("high"))
}

fn severity_name(rank: i64) -> &'static str {
    helmlock_core::Severity::from_rank(rank).as_str()
}

/// Cap untrusted text (characters, not bytes).
fn cap(s: &str, n: usize) -> String {
    let mut out: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        out.push('…');
    }
    out
}

/// Slack's required escaping: `&`, `<`, `>`. Untrusted text can then never
/// form a mention (`<!channel>`), a user ping or a disguised link.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn event_link(origin: &str, f: &NewFinding) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    format!(
        "{origin}/sessions/{}?event={}",
        enc(&f.session_id),
        enc(&f.event_id)
    )
}

/// A Slack incoming-webhook message.
pub fn slack_body(f: &NewFinding, origin: &str) -> String {
    let controls = if f.controls.is_empty() {
        String::new()
    } else {
        format!(" · {}", slack_escape(&cap(&f.controls.join(", "), 200)))
    };
    let text = format!(
        "*[{}] {}*\n{}\nRule `{}`{}\n<{}|Open in helmlock>",
        severity_name(f.severity).to_uppercase(),
        slack_escape(&cap(&f.title, 200)),
        slack_escape(&cap(&f.explanation, 500)),
        slack_escape(&cap(&f.rule_id, 100)).replace('`', "'"),
        controls,
        slack_escape(&event_link(origin, f)).replace('|', "%7C"),
    );
    json!({ "text": text, "unfurl_links": false, "unfurl_media": false }).to_string()
}

/// A generic webhook's JSON body.
pub fn webhook_body(f: &NewFinding, origin: &str) -> String {
    json!({
        "type": "helmlock.finding",
        "finding": {
            "rule_id": f.rule_id,
            "severity": severity_name(f.severity),
            "title": cap(&f.title, 500),
            "explanation": cap(&f.explanation, 2000),
            "controls": f.controls,
            "confidence": f.confidence,
            "session_id": f.session_id,
            "event_id": f.event_id,
            "tool_name": f.tool_name,
            "trace_id": f.trace_id,
            "span_id": f.span_id,
            "ts": f.ts,
        },
        "link": event_link(origin, f),
        "note": "Text fields come from agent activity and are untrusted.",
    })
    .to_string()
}

/// `sha256=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`; receivers
/// should check it and reject old timestamps.
pub fn signature(secret: &str, timestamp: i64, body: &str) -> String {
    let mac = helmlock_core::ids::hmac_sha256(
        secret.as_bytes(),
        format!("{timestamp}.{body}").as_bytes(),
    );
    format!("sha256={}", hex::encode(mac))
}

fn kv(key: &str, value: Value) -> Value {
    let v = match value {
        Value::String(s) => json!({ "stringValue": s }),
        Value::Number(n) => json!({ "intValue": n.to_string() }),
        Value::Array(a) => {
            json!({ "arrayValue": { "values": a.into_iter().map(|x| json!({ "stringValue": x.as_str().unwrap_or_default() })).collect::<Vec<_>>() } })
        }
        _ => json!({ "stringValue": "" }),
    };
    json!({ "key": key, "value": v })
}

/// OTLP/HTTP JSON logs: one log record per finding, correlated with the
/// agent's trace through `traceId`/`spanId`.
pub fn otlp_body(findings: &[NewFinding], org: &str) -> String {
    let records: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut attrs = vec![
                kv("helmlock.rule_id", json!(f.rule_id)),
                kv("helmlock.severity", json!(severity_name(f.severity))),
                kv("helmlock.controls", json!(f.controls)),
                kv("helmlock.session.id", json!(f.session_id)),
                kv("helmlock.event.id", json!(f.event_id)),
            ];
            if let Some(t) = &f.tool_name {
                attrs.push(kv("gen_ai.tool.name", json!(t)));
            }
            if let Some(c) = &f.confidence {
                attrs.push(kv("helmlock.confidence", json!(c)));
            }
            let sev_number = match f.severity {
                5 => 21, // FATAL
                4 => 17, // ERROR
                3 => 13, // WARN
                _ => 9,  // INFO
            };
            let mut rec = json!({
                "timeUnixNano": (f.ts.max(0) as u128 * 1_000_000).to_string(),
                "severityNumber": sev_number,
                "severityText": severity_name(f.severity),
                "body": { "stringValue": cap(&f.title, 500) },
                "attributes": attrs,
            });
            if let (Some(t), Some(s)) = (&f.trace_id, &f.span_id) {
                rec["traceId"] = json!(t);
                rec["spanId"] = json!(s);
            }
            rec
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [
                kv("service.name", json!("helmlock")),
                kv("helmlock.org", json!(org)),
            ]},
            "scopeLogs": [{ "scope": { "name": "helmlock" }, "logRecords": records }],
        }]
    })
    .to_string()
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .build()
        .into()
}

/// POST with up to three attempts; logs (without the URL) on failure.
fn post(agent: &ureq::Agent, d: &Destination, body: &str, extra: &[(&str, String)]) {
    for attempt in 0..3u32 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(u64::from(attempt) * 2));
        }
        let mut req = agent
            .post(&d.url)
            .header("content-type", "application/json");
        for (k, v) in extra {
            req = req.header(*k, v);
        }
        match req.send(body) {
            Ok(r) if r.status().is_success() => return,
            Ok(r) => {
                tracing::warn!(destination = %d.id, status = r.status().as_u16(), "delivery refused")
            }
            Err(e) => tracing::warn!(destination = %d.id, error = %e, "delivery failed"),
        }
    }
}

/// Deliver new findings to an organization's destinations, in the
/// background (sync never waits for Slack).
pub fn deliver(
    destinations: Vec<Destination>,
    findings: Vec<NewFinding>,
    org: String,
    origin: String,
    allow_private: bool,
) {
    if destinations.is_empty() || findings.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("helmlock-alerts".into())
        .spawn(move || {
            let agent = agent();
            for d in &destinations {
                if let Err(e) = check_url(&d.url, allow_private) {
                    tracing::warn!(destination = %d.id, reason = %e, "destination skipped");
                    continue;
                }
                match d.kind {
                    DestinationKind::Otlp => post(&agent, d, &otlp_body(&findings, &org), &[]),
                    DestinationKind::Slack => {
                        for f in findings
                            .iter()
                            .filter(|f| alertable(f, d.min_severity))
                            .take(20)
                        {
                            post(&agent, d, &slack_body(f, &origin), &[]);
                        }
                    }
                    DestinationKind::Webhook => {
                        for f in findings
                            .iter()
                            .filter(|f| alertable(f, d.min_severity))
                            .take(100)
                        {
                            let body = webhook_body(f, &origin);
                            let ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|x| x.as_secs() as i64)
                                .unwrap_or(0);
                            let sig = signature(d.secret.as_deref().unwrap_or_default(), ts, &body);
                            post(
                                &agent,
                                d,
                                &body,
                                &[
                                    ("x-helmlock-timestamp", ts.to_string()),
                                    ("x-helmlock-signature", sig),
                                ],
                            );
                        }
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding() -> NewFinding {
        NewFinding {
            event_id: "e1".into(),
            session_id: "s 1".into(),
            rule_id: "secret-exposure.network".into(),
            severity: 4,
            title: "Secret sent <!channel> <https://evil.example.test|click> & more".into(),
            explanation: "matched `curl` with a key".into(),
            controls: vec!["SOC2:CC6.7".into()],
            confidence: None,
            tool_name: Some("Bash".into()),
            trace_id: Some("0af7651916cd43dd8448eb211c80319c".into()),
            span_id: Some("b7ad6b7169203331".into()),
            ts: 1_700_000_000_000,
        }
    }

    #[test]
    fn slack_text_is_escaped_and_linked() {
        let body: Value = serde_json::from_str(&slack_body(&finding(), "https://gb.example.test"))
            .unwrap_or_default();
        let text = body["text"].as_str().unwrap_or_default();
        assert!(!text.contains("<!channel>") && text.contains("&lt;!channel&gt;"));
        assert!(!text.contains("<https://evil"));
        assert!(text.contains("&amp; more"));
        assert!(
            text.contains("<https://gb.example.test/sessions/s%201?event=e1|Open in helmlock>")
        );
        assert!(text.contains("[HIGH]"));
    }

    #[test]
    fn alert_rules() {
        let mut f = finding();
        assert!(alertable(&f, 5), "secret exposure always alerts");
        f.rule_id = "injection.override".into();
        f.severity = 2;
        f.confidence = Some("high".into());
        assert!(alertable(&f, 4));
        f.confidence = Some("low".into());
        assert!(!alertable(&f, 4));
        f.rule_id = "rce.pipe-to-shell".into();
        f.severity = 5;
        assert!(alertable(&f, 4));
    }

    #[test]
    fn webhook_signature_is_hmac_of_timestamp_and_body() {
        let body = webhook_body(&finding(), "https://gb.example.test");
        let sig = signature("s3cret", 42, &body);
        let expect = hex::encode(helmlock_core::ids::hmac_sha256(
            b"s3cret",
            format!("42.{body}").as_bytes(),
        ));
        assert_eq!(sig, format!("sha256={expect}"));
        assert!(!body.contains("output"), "no tool output in alerts");
    }

    #[test]
    fn otlp_logs_carry_trace_ids_and_controls() {
        let v: Value = serde_json::from_str(&otlp_body(&[finding()], "acme")).unwrap_or_default();
        let rec = &v["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(rec["traceId"], "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(rec["spanId"], "b7ad6b7169203331");
        assert_eq!(rec["severityNumber"], 17);
        assert!(rec["attributes"].to_string().contains("SOC2:CC6.7"));
    }

    #[test]
    fn private_and_plain_http_destinations_are_refused() {
        // Userinfo in a URL (assembled so the source has no credential-shaped literal).
        let with_userinfo = ["https://user", ":pw", "@hooks.example.test/x"].concat();
        assert!(check_url(&with_userinfo, false).is_err());
        for bad in [
            "http://hooks.example.test/x",
            "https://127.0.0.1/x",
            "https://10.1.2.3/x",
            "https://169.254.169.254/latest",
            "https://[::1]/x",
            "ftp://x",
        ] {
            assert!(check_url(bad, false).is_err(), "{bad}");
        }
        assert!(check_url("http://127.0.0.1:9/x", true).is_ok());
        assert!(check_url("https://8.8.8.8/x", false).is_ok());
        assert!(is_public(
            "1.1.1.1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
        ));
        assert!(!is_public(
            "100.64.1.1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
        ));
        assert!(!is_public(
            "::ffff:10.0.0.1"
                .parse()
                .unwrap_or(IpAddr::from([0, 0, 0, 0]))
        ));
        assert!(!is_public(
            "fd00::1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
        ));
    }
}

/// A Slack message asking the team to answer an approval request (C8b),
/// linking to the server's Approvals page. Everything from the request is
/// escaped: the summary is agent-influenced.
pub fn approval_slack_body(
    a: &helmlock_store::team::approvals::TeamApproval,
    origin: &str,
) -> String {
    let text = format!(
        "*Approval requested* by {} ({})\n{}\n```{}```\n<{}/approvals|Answer in helmlock>",
        slack_escape(&cap(&a.requester, 100)),
        slack_escape(&cap(&a.agent, 40)),
        slack_escape(&cap(&a.why, 300)),
        slack_escape(&cap(&a.summary, 300)).replace("```", "'''"),
        slack_escape(origin).replace('|', "%7C"),
    );
    json!({ "text": text, "unfurl_links": false, "unfurl_media": false }).to_string()
}

/// Tell the organization's Slack destinations about a team approval
/// request, in the background.
pub fn notify_approval(
    destinations: Vec<Destination>,
    approval: helmlock_store::team::approvals::TeamApproval,
    origin: String,
    allow_private: bool,
) {
    let slack: Vec<Destination> = destinations
        .into_iter()
        .filter(|d| d.kind == DestinationKind::Slack)
        .collect();
    if slack.is_empty() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("helmlock-approval-alert".into())
        .spawn(move || {
            let agent = agent();
            let body = approval_slack_body(&approval, &origin);
            for d in &slack {
                if check_url(&d.url, allow_private).is_ok() {
                    post(&agent, d, &body, &[]);
                }
            }
        });
}

#[cfg(test)]
mod approval_tests {
    #[test]
    fn approval_messages_escape_agent_text() {
        let a = helmlock_store::team::approvals::TeamApproval {
            id: "apr_1".into(),
            requester_id: "u_1".into(),
            requester: "Dev <!channel>".into(),
            device_id: "d".into(),
            agent: "codex".into(),
            session: "s".into(),
            project: None,
            kind: "shell_command".into(),
            tool: None,
            summary: "curl <https://evil.example.test|click> ```".into(),
            why: "Sends a secret & more".into(),
            rules: vec![],
            created: 0,
            expires: 1,
            status: "pending".into(),
        };
        let body = super::approval_slack_body(&a, "https://helmlock.example.test");
        assert!(!body.contains("<!channel>") && !body.contains("<https://evil"));
        assert!(body.contains("&lt;!channel&gt;") && body.contains("&amp;"));
        assert!(body.contains("<https://helmlock.example.test/approvals|Answer in helmlock>"));
    }
}
