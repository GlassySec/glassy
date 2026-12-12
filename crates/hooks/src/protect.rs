//! Self-protection in the hook (Phase C, C4): build the protected set for
//! this machine and session, ask `core::guard`, and turn a hit into a block
//! that no policy layer or pause can lift. A crash here blocks (fail closed).

use std::path::Path;

use helmlock_core::guard::{self, GuardInput, Protected};
use helmlock_core::policy::{Decision, FailInfo, FailMode, MatchedRule, Phase, Verdict};

use crate::{Action, Outcome};

/// Agent settings files that hold helmlock's hooks: user level (honoring
/// each agent's config-dir variable) and in the action's project.
fn settings_files(env: &dyn Fn(&str) -> Option<String>, cwd: Option<&str>) -> Vec<String> {
    let home = env("HOME")
        .or_else(|| env("USERPROFILE"))
        .unwrap_or_default();
    let dir = |var: &str, default: &str| {
        env(var)
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("{home}/{default}"))
    };
    let claude = dir("CLAUDE_CONFIG_DIR", ".claude");
    let codex = dir("CODEX_HOME", ".codex");
    let cursor = dir("CURSOR_CONFIG_DIR", ".cursor");
    let copilot = dir("COPILOT_HOME", ".copilot");
    let gemini_home = env("GEMINI_CLI_HOME")
        .filter(|v| !v.is_empty())
        .unwrap_or(home);
    let mut files = vec![
        format!("{claude}/settings.json"),
        format!("{claude}/settings.local.json"),
        format!("{codex}/hooks.json"),
        format!("{codex}/config.toml"),
        format!("{cursor}/hooks.json"),
        format!("{gemini_home}/.gemini/settings.json"),
        format!("{copilot}/hooks/helmlock.json"),
        // An install from before the rename to helmlock.
        format!("{copilot}/hooks/glassbox.json"),
        format!("{copilot}/config.json"),
    ];
    if let Some(cwd) = cwd {
        for rel in [
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".codex/hooks.json",
            ".codex/config.toml",
            ".cursor/hooks.json",
            ".gemini/settings.json",
        ] {
            files.push(format!("{cwd}/{rel}"));
        }
    }
    files
}

/// The protected set for a data directory and an action's project.
pub fn protected(
    root: &Path,
    cwd: Option<&str>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Protected {
    let norm = |p: &str| guard::normalize(p, cwd, env);
    // The data directory as written and as resolved (symlinks, /private/…).
    let lexical = norm(&root.to_string_lossy());
    let resolved = std::fs::canonicalize(root)
        .map(|p| norm(&p.to_string_lossy()))
        .unwrap_or_else(|_| lexical.clone());
    // The project folder under the current and earlier names, and the old
    // default data directories if they still exist (docs/RENAMING.md).
    let mut extra: Vec<String> = cwd
        .into_iter()
        .flat_map(|c| {
            std::iter::once(helmlock_core::product::NAME)
                .chain(helmlock_core::product::LEGACY_NAMES.iter().copied())
                .map(move |n| format!("{c}/.{n}"))
        })
        .map(|p| norm(&p))
        .collect();
    extra.extend(
        helmlock_store::DataDir::legacy_dirs()
            .iter()
            .map(|p| norm(&p.to_string_lossy())),
    );
    if resolved != lexical {
        extra.push(resolved);
    }
    Protected {
        readable: ["rules.toml", "policy.toml", "policy.lkg.toml"]
            .iter()
            .map(|f| norm(&root.join(f).to_string_lossy()))
            .collect(),
        data_dir: lexical,
        agent_settings: settings_files(env, cwd).iter().map(|f| norm(f)).collect(),
        binary: std::env::current_exe()
            .ok()
            .map(|p| norm(&p.to_string_lossy())),
        extra,
    }
}

fn block(
    rule: &str,
    message: String,
    guidance: &str,
    paused: bool,
    fail: Option<FailInfo>,
) -> Outcome {
    Outcome {
        verdict: Verdict {
            decision: Decision::Block,
            rules: vec![MatchedRule {
                id: rule.to_owned(),
                decision: Decision::Block,
                layer: "self-protection".into(),
            }],
            message,
            guidance: guidance.to_owned(),
        },
        // Self-protection is enforced even while paused.
        enforced: true,
        paused,
        fail,
    }
}

/// Self-protection for an action before it runs: `Some` blocks it.
pub fn check(
    action: &Action,
    root: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    paused: bool,
) -> Option<Outcome> {
    if action.phase != Phase::Pre {
        return None;
    }
    let cwd = action.project.as_deref();
    let prot = protected(root, cwd, env);
    let e = &action.event;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        guard::check(
            &GuardInput {
                kind: e.kind,
                tool_name: e.tool_name.as_deref(),
                input: e.input.as_ref(),
                file_path: e.file.as_ref().map(|f| f.path.as_str()),
                normalize: &|p| guard::normalize(p, cwd, env),
                read_file: &|p| std::fs::read_to_string(guard::expand(p, cwd, env)).ok(),
            },
            &prot,
        )
    }));
    match result {
        Ok(None) => None,
        Ok(Some(hit)) => Some(block(hit.rule, hit.message, hit.guidance, paused, None)),
        // Self-protection fails closed.
        Err(_) => Some(block(
            "self-protection.error",
            "helmlock couldn't check this action against its self-protection, so it was stopped."
                .into(),
            "Ask the user to run it, or to run `helmlock doctor`.",
            paused,
            Some(FailInfo {
                mode: FailMode::Closed,
                reason: "self-protection crashed".into(),
            }),
        )),
    }
}
