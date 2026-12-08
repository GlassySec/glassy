//! `glassbox discover` (Phase C, C5): which AI agents are on this machine,
//! which are running, which MCP servers they're configured with, and
//! whether glassbox's hooks are in place. Read-only, no network.
//!
//! It flags an installed or running agent without glassbox's hooks, hooks
//! switched off, agents glassbox can't hook yet, and MCP servers configured
//! but never seen in use.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use serde_json::Value;

use crate::install::{self, Target};
use crate::integrity::{self, HookState};

/// An agent glassbox knows how to find.
struct Known {
    id: &'static str,
    label: &'static str,
    binaries: &'static [&'static str],
    /// Relative to the home directory.
    dirs: &'static [&'static str],
    /// JSON files (relative to home) with an `mcpServers` object.
    mcp_json: &'static [&'static str],
    target: Option<Target>,
}

const KNOWN: &[Known] = &[
    Known {
        id: "claude-code",
        label: "Claude Code",
        binaries: &["claude"],
        dirs: &[".claude"],
        mcp_json: &[".claude.json"],
        target: Some(Target::ClaudeCode),
    },
    Known {
        id: "codex",
        label: "Codex CLI",
        binaries: &["codex"],
        dirs: &[".codex"],
        mcp_json: &[],
        target: Some(Target::Codex),
    },
    Known {
        id: "cursor",
        label: "Cursor",
        binaries: &["cursor", "cursor-agent"],
        dirs: &[".cursor"],
        mcp_json: &[".cursor/mcp.json"],
        target: Some(Target::Cursor),
    },
    Known {
        id: "gemini-cli",
        label: "Gemini CLI",
        binaries: &["gemini"],
        dirs: &[".gemini"],
        mcp_json: &[".gemini/settings.json"],
        target: Some(Target::Gemini),
    },
    Known {
        id: "copilot-cli",
        label: "Copilot CLI",
        binaries: &["copilot"],
        dirs: &[".copilot"],
        mcp_json: &[".copilot/mcp-config.json"],
        target: Some(Target::Copilot),
    },
    Known {
        id: "devin",
        label: "Devin CLI",
        binaries: &["devin"],
        dirs: &[".devin"],
        mcp_json: &[],
        target: None,
    },
    Known {
        id: "opencode",
        label: "OpenCode",
        binaries: &["opencode"],
        dirs: &[".config/opencode", ".local/share/opencode"],
        mcp_json: &[],
        target: None,
    },
    Known {
        id: "grok",
        label: "Grok Build CLI",
        binaries: &["grok"],
        dirs: &[".grok"],
        mcp_json: &[],
        target: None,
    },
    Known {
        id: "antigravity",
        label: "Antigravity",
        binaries: &["antigravity"],
        dirs: &[".antigravity"],
        mcp_json: &[],
        target: None,
    },
    Known {
        id: "aider",
        label: "Aider",
        binaries: &["aider"],
        dirs: &[],
        mcp_json: &[],
        target: None,
    },
    Known {
        id: "goose",
        label: "Goose",
        binaries: &["goose"],
        dirs: &[".config/goose"],
        mcp_json: &[],
        target: None,
    },
    Known {
        id: "amp",
        label: "Amp",
        binaries: &["amp"],
        dirs: &[".config/amp"],
        mcp_json: &[],
        target: None,
    },
];

/// VS Code extensions that are agents (prefix of the extension folder).
const EXTENSIONS: &[(&str, &str)] = &[
    ("saoudrizwan.claude-dev-", "Cline"),
    ("rooveterinaryinc.roo-cline-", "Roo Code"),
    ("continue.continue-", "Continue"),
    ("github.copilot-chat-", "GitHub Copilot Chat"),
];

#[derive(Debug, Serialize)]
pub struct Found {
    pub id: String,
    pub label: String,
    pub installed: bool,
    pub running: bool,
    /// `intact`, `missing: …`, `off: …`, `not installed`, `not supported`.
    pub hooks: String,
    pub mcp_servers: Vec<McpServer>,
    pub flags: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct McpServer {
    pub name: String,
    /// Seen in use in a recorded session.
    pub seen: bool,
}

fn home() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

fn on_path(bin: &str) -> bool {
    let exts: &[&str] = if cfg!(windows) {
        &[".exe", ".cmd", ".bat", ""]
    } else {
        &[""]
    };
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p)
            .any(|dir| exts.iter().any(|e| dir.join(format!("{bin}{e}")).is_file()))
    })
}

/// Names of running processes (lowercase, without `.exe`).
fn processes() -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    #[cfg(target_os = "linux")]
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if let Ok(name) = std::fs::read_to_string(e.path().join("comm")) {
            out.insert(name.trim().to_lowercase());
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(o) = std::process::Command::new("ps")
        .args(["-axo", "comm="])
        .output()
    {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            out.insert(l.trim().rsplit('/').next().unwrap_or("").to_lowercase());
        }
    }
    #[cfg(windows)]
    if let Ok(o) = std::process::Command::new("tasklist")
        .args(["/fo", "csv", "/nh"])
        .output()
    {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            let name = l
                .split(',')
                .next()
                .unwrap_or("")
                .trim_matches('"')
                .to_lowercase();
            out.insert(name.trim_end_matches(".exe").to_owned());
        }
    }
    out
}

fn mcp_from_json(path: &Path) -> Vec<String> {
    let Some(v) = std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
    else {
        return Vec::new();
    };
    let mut names: Vec<String> = v["mcpServers"]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    // Claude Code keeps per-project servers under `projects`.
    if let Some(projects) = v["projects"].as_object() {
        for p in projects.values() {
            if let Some(m) = p["mcpServers"].as_object() {
                names.extend(m.keys().cloned());
            }
        }
    }
    names
}

fn mcp_from_codex(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("config.toml"))
        .ok()
        .and_then(|t| toml::from_str::<toml::Value>(&t).ok())
        .and_then(|v| {
            v.get("mcp_servers")
                .and_then(|m| m.as_table())
                .map(|m| m.keys().cloned().collect())
        })
        .unwrap_or_default()
}

/// MCP servers glassbox has seen in use (from the store, read-only).
fn seen_servers() -> BTreeSet<String> {
    let Ok(dir) = glassbox_store::DataDir::resolve() else {
        return BTreeSet::new();
    };
    let Ok(store) = glassbox_store::Store::open_read_only(&dir.db_path()) else {
        return BTreeSet::new();
    };
    store
        .conn()
        .prepare("SELECT DISTINCT server FROM mcp_servers")
        .and_then(|mut s| {
            s.query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<BTreeSet<_>, _>>()
        })
        .unwrap_or_default()
}

/// Everything `discover` finds, for a home directory and working directory.
pub fn discover(home: &Path, cwd: Option<&Path>) -> Vec<Found> {
    let running = processes();
    let seen = seen_servers();
    let mut out = Vec::new();
    for k in KNOWN {
        let installed =
            k.binaries.iter().any(|b| on_path(b)) || k.dirs.iter().any(|d| home.join(d).exists());
        let is_running = k.binaries.iter().any(|b| running.contains(*b));
        if !installed && !is_running {
            continue;
        }
        let mut servers: Vec<String> = k
            .mcp_json
            .iter()
            .flat_map(|f| mcp_from_json(&home.join(f)))
            .collect();
        if k.id == "codex" {
            servers.extend(mcp_from_codex(&home.join(".codex")));
        }
        if k.id == "claude-code"
            && let Some(c) = cwd
        {
            servers.extend(mcp_from_json(&c.join(".mcp.json")));
        }
        servers.sort();
        servers.dedup();
        let mut flags = Vec::new();
        let hooks =
            match k.target {
                None => {
                    flags.push(format!(
                        "glassbox can't hook {} yet: it isn't recorded or enforced",
                        k.label
                    ));
                    "not supported".to_owned()
                }
                Some(t) => {
                    match install::config_file(t) {
                        None => "unknown".into(),
                        Some(cfg) => match integrity::state_of(
                            t,
                            &cfg,
                            "",
                            &crate::setup::HookOptions::default(),
                            cwd,
                        ) {
                            HookState::NotInstalled => {
                                flags.push(format!(
                            "{} {} without glassbox's hooks: run `glassbox install --agent {}`",
                            k.label,
                            if is_running { "is running" } else { "is installed" },
                            t.name()
                        ));
                                "not installed".into()
                            }
                            HookState::Unreadable(e) => format!("unreadable: {e}"),
                            s @ HookState::Installed { .. } if !s.intact() => {
                                flags.push(format!("{}: {}", k.label, s.problem()));
                                format!("broken: {}", s.problem())
                            }
                            _ => "intact".into(),
                        },
                    }
                }
            };
        let mcp_servers: Vec<McpServer> = servers
            .into_iter()
            .map(|name| McpServer {
                seen: seen.contains(&name),
                name,
            })
            .collect();
        for m in mcp_servers.iter().filter(|m| !m.seen) {
            flags.push(format!(
                "MCP server {} is configured in {} but never seen in use",
                m.name, k.label
            ));
        }
        out.push(Found {
            id: k.id.into(),
            label: k.label.into(),
            installed,
            running: is_running,
            hooks,
            mcp_servers,
            flags,
        });
    }
    // Agents inside VS Code.
    let ext_dir = home.join(".vscode").join("extensions");
    for (prefix, label) in EXTENSIONS {
        let present = std::fs::read_dir(&ext_dir)
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(prefix));
        if present {
            out.push(Found {
                id: prefix.trim_end_matches('-').into(),
                label: (*label).into(),
                installed: true,
                running: false,
                hooks: "not supported".into(),
                mcp_servers: Vec::new(),
                flags: vec![format!(
                    "{label} (VS Code) isn't recorded or enforced by glassbox"
                )],
            });
        }
    }
    out
}

/// `glassbox discover [--json]`.
pub fn run(json: bool) -> anyhow::Result<ExitCode> {
    let home = home().ok_or_else(|| anyhow::anyhow!("can't find your home directory"))?;
    let cwd = std::env::current_dir().ok();
    let found = discover(&home, cwd.as_deref());
    if json {
        println!("{}", serde_json::to_string_pretty(&found)?);
        return Ok(ExitCode::SUCCESS);
    }
    if found.is_empty() {
        println!("No AI coding agents found on this machine.");
    }
    for f in &found {
        println!(
            "{}{}  hooks: {}",
            f.label,
            if f.running { " (running)" } else { "" },
            f.hooks
        );
        if !f.mcp_servers.is_empty() {
            println!(
                "  MCP servers: {}",
                f.mcp_servers
                    .iter()
                    .map(|m| if m.seen {
                        m.name.clone()
                    } else {
                        format!("{} (never seen)", m.name)
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for flag in &f.flags {
            println!("  ! {flag}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_agents_hooks_and_mcp_servers_in_a_home() -> std::io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path();
        std::fs::create_dir_all(home.join(".gemini"))?;
        std::fs::write(
            home.join(".gemini/settings.json"),
            r#"{"mcpServers": {"tracker": {"command": "tracker-mcp"}}}"#,
        )?;
        std::fs::create_dir_all(home.join(".config/goose"))?;
        std::fs::create_dir_all(home.join(".vscode/extensions/continue.continue-1.2.3"))?;
        let found = discover(home, None);
        let gemini = found.iter().find(|f| f.id == "gemini-cli").expect("gemini");
        assert_eq!(gemini.mcp_servers.len(), 1);
        assert!(gemini.flags.iter().any(|f| f.contains("never seen")));
        let goose = found.iter().find(|f| f.id == "goose").expect("goose");
        assert_eq!(goose.hooks, "not supported");
        assert!(found.iter().any(|f| f.label == "Continue"));
        Ok(())
    }
}
