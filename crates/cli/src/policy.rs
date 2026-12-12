//! `helmlock pause` / `resume` and `helmlock policy test` (Phase C, C1a).

use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Subcommand;
use helmlock_store::DataDir;
use serde_json::json;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `90s`, `30m`, `2h` (a bare number is minutes).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num
        .parse()
        .map_err(|_| format!("bad duration {s:?} (e.g. 30m, 2h)"))?;
    let secs = match unit {
        "s" => n,
        "" | "m" => n * 60,
        "h" => n * 3600,
        _ => return Err(format!("bad duration unit in {s:?} (use s, m or h)")),
    };
    if secs == 0 {
        return Err("the duration must be more than zero".into());
    }
    Ok(Duration::from_secs(secs))
}

pub fn pause(for_: Option<String>, reason: Option<String>) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    dir.ensure()?;
    if !helmlock_hooks::load_policy(dir.root(), now_ms()).allow_pause {
        bail!("your organization's policy doesn't allow pausing enforcement");
    }
    let duration = match for_ {
        Some(s) => parse_duration(&s).map_err(anyhow::Error::msg)?,
        None => helmlock_hooks::pause::DEFAULT_PAUSE,
    };
    if duration > helmlock_hooks::pause::MAX_PAUSE {
        eprintln!("note: pauses last at most 24 hours; pausing for 24 hours.");
    }
    let p = helmlock_hooks::pause::start(
        dir.root(),
        now_ms(),
        duration,
        reason.as_deref().unwrap_or(""),
    )
    .context("pausing enforcement")?;
    println!(
        "Enforcement paused until {} (UTC). Recording continues; receipts say what would have happened. `helmlock resume` ends it early.",
        helmlock_core::time::format_rfc3339_utc(p.until)
    );
    Ok(ExitCode::SUCCESS)
}

pub fn resume() -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    if helmlock_hooks::pause::resume(dir.root(), now_ms())? {
        println!("Enforcement resumed.");
    } else {
        println!("Enforcement wasn't paused.");
    }
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Show what your policy would decide for one action, without running
    /// or recording anything. Exit code: 0 allowed, 1 asked, 2 blocked.
    Test {
        /// A shell command, e.g. 'cat ~/.ssh/id_rsa'.
        command: Option<String>,
        /// Test reading this file instead.
        #[arg(long, conflicts_with_all = ["command", "url", "payload"])]
        read: Option<String>,
        /// Test fetching this URL instead.
        #[arg(long, conflicts_with_all = ["command", "read", "payload"])]
        url: Option<String>,
        /// Test a raw Claude Code hook payload from this file (`-` for stdin).
        #[arg(long, conflicts_with_all = ["command", "read", "url"])]
        payload: Option<String>,
        /// The project directory the action runs in.
        #[arg(long, default_value = ".")]
        cwd: String,
    },
    /// Replay your recorded history through a candidate policy and show what
    /// each rule would have done (nothing is changed).
    Simulate {
        /// A candidate rules file (default: your current rules.toml).
        #[arg(long)]
        policy: Option<std::path::PathBuf>,
        /// Apply a preset on top (observe-everything, developer-safe, strict).
        #[arg(long)]
        preset: Option<String>,
        /// Override one rule: --set rule-id=decision (repeatable).
        #[arg(long = "set")]
        set: Vec<String>,
        /// Only the last N days.
        #[arg(long)]
        days: Option<u64>,
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// List the presets, or switch rules.toml to one (after showing its
    /// simulation).
    Preset {
        name: Option<String>,
        /// Show the simulation without changing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Set one rule's decision in rules.toml.
    Set {
        rule: String,
        /// observe, warn, guide, ask or block.
        decision: String,
    },
}

pub fn run(cmd: PolicyCmd) -> anyhow::Result<ExitCode> {
    match cmd {
        PolicyCmd::Test {
            command,
            read,
            url,
            payload,
            cwd,
        } => test(command, read, url, payload, cwd),
        PolicyCmd::Simulate {
            policy,
            preset,
            set,
            days,
            json,
        } => crate::simulate::simulate_cmd(policy, preset, set, days, json),
        PolicyCmd::Preset { name, dry_run } => crate::simulate::preset_cmd(name, dry_run),
        PolicyCmd::Set { rule, decision } => crate::simulate::set_cmd(&rule, &decision),
    }
}

fn test(
    command: Option<String>,
    read: Option<String>,
    url: Option<String>,
    payload: Option<String>,
    cwd: String,
) -> anyhow::Result<ExitCode> {
    let cwd = std::fs::canonicalize(&cwd)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or(cwd);
    let base = |tool: &str, input: serde_json::Value| {
        json!({
            "session_id": "policy-test",
            "hook_event_name": "PreToolUse",
            "cwd": cwd,
            "tool_name": tool,
            "tool_use_id": "policy-test",
            "tool_input": input,
            "permission_mode": "default",
        })
        .to_string()
        .into_bytes()
    };
    let bytes = match (command, read, url, payload) {
        (Some(c), _, _, _) => base("Bash", json!({ "command": c })),
        (_, Some(p), _, _) => base("Read", json!({ "file_path": p })),
        (_, _, Some(u), _) => base("WebFetch", json!({ "url": u, "prompt": "policy test" })),
        (_, _, _, Some(f)) if f == "-" => {
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut b)?;
            b
        }
        (_, _, _, Some(f)) => std::fs::read(&f).with_context(|| format!("reading {f}"))?,
        _ => bail!("give a command, --read PATH, --url URL or --payload FILE"),
    };
    let dir = DataDir::resolve().ok();
    let Some((_, outcome, reply, source)) =
        helmlock_hooks::simulate(dir.as_ref().map(|d| d.root()), &bytes, now_ms())
    else {
        bail!(
            "that payload isn't an action helmlock decides on (PreToolUse, PostToolUse or UserPromptSubmit)"
        );
    };
    let v = &outcome.verdict;
    println!(
        "Decision: {}{}",
        v.decision.as_str(),
        if outcome.paused {
            " (paused: not enforced)"
        } else {
            ""
        }
    );
    println!("Policy:   {source}");
    if let Some(Ok(Some(org))) = dir.as_ref().map(|d| helmlock_store::org::load(d.root())) {
        println!(
            "Org:      {} policy version {} (a floor: local settings can't weaken it)",
            org.org, org.version
        );
    }
    if v.rules.is_empty() {
        println!("Rules:    none matched");
    } else {
        println!("Rules:");
        for r in &v.rules {
            println!("  {:<8} {} ({})", r.decision.as_str(), r.id, r.layer);
        }
    }
    if !v.message.is_empty() {
        println!("Message:  {}", v.message);
    }
    if !v.guidance.is_empty() {
        println!("Guidance: {}", v.guidance);
    }
    if reply.stdout.is_empty() {
        println!("Reply to Claude Code: none (allowed)");
    } else {
        println!(
            "Reply to Claude Code: {}",
            String::from_utf8_lossy(&reply.stdout).trim_end()
        );
    }
    use helmlock_core::policy::Decision;
    Ok(ExitCode::from(match (outcome.enforced, v.decision) {
        (true, Decision::Block) => 2,
        (true, Decision::Ask) => 1,
        _ => 0,
    }))
}

/// `helmlock hook-fields`: the event names and field names (never values)
/// helmlock has received from an agent's hooks, so a maintainer can confirm
/// the payload format against real agents without sharing any data.
pub fn hook_fields(agent: Option<String>) -> anyhow::Result<ExitCode> {
    use std::collections::{BTreeMap, BTreeSet};
    let dir = DataDir::resolve()?;
    let mut by_event: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    fn keys(prefix: &str, v: &serde_json::Value, out: &mut BTreeSet<String>, depth: usize) {
        if let serde_json::Value::Object(m) = v {
            for (k, child) in m {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.insert(path.clone());
                if depth < 2 {
                    keys(&path, child, out, depth + 1);
                }
            }
        }
    }
    for f in std::fs::read_dir(dir.spool_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        for line in std::fs::read_to_string(f.path())
            .unwrap_or_default()
            .lines()
        {
            let Ok(rec) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let Some(payload) = rec.get("payload") else {
                continue;
            };
            let who = rec
                .get("agent")
                .and_then(|a| a.as_str())
                .unwrap_or("claude-code")
                .to_owned();
            if agent.as_deref().is_some_and(|a| a != who) {
                continue;
            }
            // Event names are protocol constants, not user data.
            let event: String = payload
                .get("hook_event_name")
                .and_then(|e| e.as_str())
                .unwrap_or("?")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(40)
                .collect();
            keys("", payload, by_event.entry((who, event)).or_default(), 0);
        }
    }
    if by_event.is_empty() {
        println!(
            "No hook payloads recorded yet. Install the hooks (`helmlock install`), use the agent, then run this again."
        );
        return Ok(ExitCode::SUCCESS);
    }
    println!("Field names only (no values) of the hook payloads helmlock received:");
    for ((who, event), fields) in by_event {
        println!("\n{who} {event}:");
        for f in fields {
            println!("  {f}");
        }
    }
    Ok(ExitCode::SUCCESS)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse_duration("30"), Ok(Duration::from_secs(1800)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_secs(7200)));
        assert!(parse_duration("0m").is_err());
        assert!(parse_duration("3d").is_err());
        assert!(parse_duration("soon").is_err());
    }
}
