//! `glassbox approve` (Phase C, C3): answer an approval request at a
//! terminal.
//!
//! An agent must never answer its own approval, so this command:
//! - is blocked for agents by self-protection (it changes state);
//! - needs an interactive terminal (no `--yes`);
//! - asks for the short code that only `glassbox up`'s terminal (and,
//!   later, the UI and notifications) shows, never anything the agent sees;
//! - refuses to run under a known agent process (best effort).

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

use glassbox_core::approval::{Request, Scope, Verdict, code_matches};
use glassbox_hooks::approval;
use glassbox_store::DataDir;

/// Programs that run agents; an ancestor with one of these names means an
/// agent may be driving this terminal.
const AGENT_PROGRAMS: &[&str] = &[
    "claude",
    "codex",
    "cursor",
    "cursor-agent",
    "gemini",
    "copilot",
];

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The names of this process's ancestors (best effort: Linux and macOS).
fn ancestors() -> Vec<String> {
    let mut out = Vec::new();
    let mut pid = std::process::id();
    for _ in 0..32 {
        let Some(ppid) = parent_of(pid) else {
            break;
        };
        if ppid <= 1 || ppid == pid {
            break;
        }
        pid = ppid;
        out.push(process_name(pid).unwrap_or_default());
    }
    out
}

#[cfg(target_os = "linux")]
fn parent_of(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `pid (comm) state ppid …`; comm may contain spaces and parentheses.
    let rest = &stat[stat.rfind(')')? + 2..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn process_name(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_owned())
}

#[cfg(target_os = "macos")]
fn ps(pid: u32, field: &str) -> Option<String> {
    let out = std::process::Command::new("ps")
        .args(["-o", &format!("{field}="), "-p", &pid.to_string()])
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[cfg(target_os = "macos")]
fn parent_of(pid: u32) -> Option<u32> {
    ps(pid, "ppid")?.parse().ok()
}

#[cfg(target_os = "macos")]
fn process_name(pid: u32) -> Option<String> {
    ps(pid, "comm")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn parent_of(_: u32) -> Option<u32> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_name(_: u32) -> Option<String> {
    None
}

/// Whether a process name is an agent's.
pub fn is_agent_program(name: &str) -> bool {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    AGENT_PROGRAMS.contains(&base.as_str())
}

fn ago(now: i64, then: i64) -> String {
    crate::doctor::ago(now, then)
}

fn show(r: &Request, now: i64) {
    println!("Approval {}  ({}, {})", r.id, r.agent, ago(now, r.created));
    println!("  Why:    {}", r.why);
    println!("  Action: {}", r.summary);
    println!("  Rules:  {}", r.rules.join(", "));
    if let Some(p) = &r.project {
        println!("  Project: {p}");
    }
    println!("  Session: {}", r.session);
}

fn prompt(question: &str) -> std::io::Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

/// `glassbox approve [ID] [--deny] [--scope once|session|window] [--for 1h]`.
pub fn run(
    id: Option<String>,
    deny: bool,
    scope: Option<String>,
    for_: Option<String>,
) -> anyhow::Result<ExitCode> {
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        eprintln!(
            "glassbox approve needs an interactive terminal (an agent must never answer its own approval)."
        );
        return Ok(ExitCode::FAILURE);
    }
    if let Some(agent) = ancestors().into_iter().find(|n| is_agent_program(n)) {
        eprintln!(
            "glassbox approve won't run inside an agent ({agent}). Run it in your own terminal."
        );
        return Ok(ExitCode::FAILURE);
    }
    let dir = DataDir::resolve()?;
    let root = dir.root();
    let now = now_ms();
    let Some(key) = approval::key(root, false).ok().flatten() else {
        println!("No approval requests.");
        return Ok(ExitCode::SUCCESS);
    };
    let pending = approval::pending(root, &key, now);
    let request = match id {
        Some(id) => match approval::load_request(root, &id, &key) {
            Some(r) => r,
            None => {
                eprintln!("No approval request {id}.");
                return Ok(ExitCode::FAILURE);
            }
        },
        None => match pending.as_slice() {
            [] => {
                println!("No approval requests are waiting.");
                return Ok(ExitCode::SUCCESS);
            }
            [one] => one.clone(),
            many => {
                println!("{} approval requests are waiting:", many.len());
                for r in many {
                    println!("  {}  {}  {}", r.id, ago(now, r.created), r.why);
                }
                println!("Answer one with `glassbox approve <id>`.");
                return Ok(ExitCode::SUCCESS);
            }
        },
    };
    show(&request, now);
    let scope = match scope.as_deref() {
        None => Scope::Once,
        Some(s) => Scope::parse(s)
            .ok_or_else(|| anyhow::anyhow!("--scope must be once, session or window"))?,
    };
    let policy = glassbox_hooks::load_policy(root, now).rules.approvals();
    let until = if scope == Scope::Window {
        let d = crate::policy::parse_duration(for_.as_deref().unwrap_or("1h"))
            .map_err(|e| anyhow::anyhow!(e))?;
        let max = std::time::Duration::from_secs(policy.max_window_hours.saturating_mul(3600));
        if d > max {
            anyhow::bail!("--for can be at most {} h", policy.max_window_hours);
        }
        Some(now.saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)))
    } else {
        None
    };
    let code = prompt("Code shown by `glassbox up` for this request: ")?;
    if !code_matches(&request.code, &code) {
        eprintln!("That code doesn't match; nothing was answered.");
        return Ok(ExitCode::FAILURE);
    }
    let verdict = if deny {
        Verdict::Denied
    } else {
        let yes = prompt(&format!("Approve ({})? [y/N] ", scope.as_str()))?;
        if matches!(yes.to_ascii_lowercase().as_str(), "y" | "yes") {
            Verdict::Approved
        } else {
            Verdict::Denied
        }
    };
    let answerer = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local user".into());
    answer(root, &request, verdict, scope, until, &answerer, now_ms())?;
    println!(
        "{} {}.",
        match verdict {
            Verdict::Approved => "Approved",
            Verdict::Denied => "Denied",
        },
        request.id
    );
    Ok(ExitCode::SUCCESS)
}

fn answer(
    root: &Path,
    r: &Request,
    verdict: Verdict,
    scope: Scope,
    until: Option<i64>,
    answerer: &str,
    now: i64,
) -> anyhow::Result<()> {
    approval::answer(
        root, &r.id, verdict, scope, until, "terminal", answerer, r.created, now,
    )
    .map_err(|e| anyhow::anyhow!("couldn't record the answer: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_programs_are_recognized() {
        assert!(is_agent_program("claude"));
        assert!(is_agent_program("/usr/local/bin/codex"));
        assert!(is_agent_program("C:\\Tools\\gemini.exe"));
        assert!(!is_agent_program("bash"));
        assert!(!is_agent_program("zsh"));
    }
}
