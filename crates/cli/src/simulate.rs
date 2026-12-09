//! `glassbox policy simulate`, `policy preset` and `policy set` (Phase C,
//! C6). The simulator replays the recorded history through a candidate
//! policy; `preset` and `set` change `rules.toml` (keeping its comments and
//! a backup), only after the candidate loads cleanly.
//!
//! Agents can't run `preset` or `set` (self-protection); `simulate` only
//! reads.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, bail};
use glassbox_core::policy::Decision;
use glassbox_core::policy_text::{with_decision, with_preset};
use glassbox_core::risk::{RuleSet, presets};
use glassbox_store::simulate::{Simulation, simulate};
use glassbox_store::{DataDir, Store};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn rules_path(dir: &DataDir) -> PathBuf {
    dir.root().join("rules.toml")
}

fn current_rules(dir: &DataDir) -> String {
    std::fs::read_to_string(rules_path(dir)).unwrap_or_default()
}

/// Write `rules.toml`, keeping the previous one as a dated backup.
fn write_rules(dir: &DataDir, src: &str) -> anyhow::Result<()> {
    // The first command on a new machine may be this one: create the data
    // directory (owner-only) rather than fail with "No such file".
    dir.ensure()
        .with_context(|| format!("creating {}", dir.root().display()))?;
    let path = rules_path(dir);
    if path.exists() {
        let stamp = glassbox_core::time::format_rfc3339_utc(now_ms()).replace(['-', ':'], "");
        let backup = dir
            .root()
            .join(format!("rules.toml.glassbox-backup-{stamp}"));
        std::fs::copy(&path, &backup).with_context(|| format!("backing up {}", path.display()))?;
    }
    let tmp = dir.root().join("rules.toml.tmp");
    std::fs::write(&tmp, src)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn run_simulation(src: &str, days: Option<u64>) -> anyhow::Result<Simulation> {
    let dir = DataDir::resolve()?;
    let full =
        glassbox_store::canary::with_canaries(dir.root(), Some(src.to_owned())).unwrap_or_default();
    let rules = RuleSet::load(Some(&full)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let db = dir.db_path();
    if !db.exists() {
        return Ok(Simulation::default());
    }
    let store = Store::open_read_only(&db).context("opening the database")?;
    let since = days.map(|d| now_ms().saturating_sub(i64::try_from(d).unwrap_or(0) * 86_400_000));
    Ok(simulate(store.conn(), &rules, since, None)?)
}

fn print_simulation(sim: &Simulation) {
    if sim.events == 0 {
        println!("Nothing recorded to replay yet (run `glassbox import` or `glassbox up`).");
        return;
    }
    println!(
        "Replayed {} recorded events through the candidate policy.",
        sim.events
    );
    if sim.rules.is_empty() {
        println!("It would have done nothing: no rule above observe matched.");
    }
    for r in &sim.rules {
        println!(
            "\n  {:<5}  {}  ({})\n         {} action{} in {} session{}, {} project{}",
            r.decision.as_str(),
            r.rule_id,
            r.layer,
            r.actions,
            if r.actions == 1 { "" } else { "s" },
            r.sessions,
            if r.sessions == 1 { "" } else { "s" },
            r.projects,
            if r.projects == 1 { "" } else { "s" },
        );
        for e in r.examples.iter().take(3) {
            println!(
                "         {}  {}  {}",
                glassbox_core::time::format_rfc3339_utc(e.ts),
                e.session_id,
                e.summary
            );
        }
    }
    println!(
        "\nThese are decisions on what actually happened. After a real block the agent would have done something else, so read them as exposure, not a prediction."
    );
}

/// `glassbox policy simulate`.
pub fn simulate_cmd(
    policy: Option<PathBuf>,
    preset: Option<String>,
    set: Vec<String>,
    days: Option<u64>,
    json: bool,
) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    let mut src = match &policy {
        Some(p) => {
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?
        }
        None => current_rules(&dir),
    };
    if let Some(name) = &preset {
        src = with_preset(&src, name);
    }
    for s in &set {
        let Some((rule, decision)) = s.split_once('=') else {
            bail!("--set takes rule-id=decision, e.g. --set secret-read.ssh=block");
        };
        src = with_decision(&src, rule.trim(), decision.trim());
    }
    let sim = run_simulation(&src, days)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&sim)?);
    } else {
        print_simulation(&sim);
    }
    Ok(ExitCode::SUCCESS)
}

/// `glassbox policy preset [NAME] [--dry-run]`.
pub fn preset_cmd(name: Option<String>, dry_run: bool) -> anyhow::Result<ExitCode> {
    let Some(name) = name else {
        for p in presets() {
            println!(
                "{}\n  {}\n  Doesn't stop: {}\n",
                p.name, p.summary, p.does_not_stop
            );
        }
        println!("Switch with `glassbox policy preset <name>` (it shows the simulation first).");
        return Ok(ExitCode::SUCCESS);
    };
    let Some(p) = presets().into_iter().find(|p| p.name == name) else {
        bail!("unknown preset {name:?}; `glassbox policy preset` lists them");
    };
    let dir = DataDir::resolve()?;
    let src = with_preset(&current_rules(&dir), &name);
    println!(
        "{}: {}\nDoesn't stop: {}\n",
        p.name, p.summary, p.does_not_stop
    );
    print_simulation(&run_simulation(&src, Some(30))?);
    if dry_run {
        println!("\nDry run: rules.toml was not changed.");
        return Ok(ExitCode::SUCCESS);
    }
    write_rules(&dir, &src)?;
    println!("\nrules.toml now uses the {name} preset (your own [decisions] still win).");
    print_refresh();
    Ok(ExitCode::SUCCESS)
}

/// Bring installed hooks in line with the policy just written, so a rule
/// that asks or blocks is enforced at once: approvals get time to wait,
/// and a broken install fails closed (Phase C, C3).
fn print_refresh() {
    let (lines, any) = crate::install::refresh();
    for l in &lines {
        println!("{l}");
    }
    if !any {
        println!(
            "No agent has glassbox's hooks yet: run `glassbox install` so this policy decides before tool calls."
        );
    }
}

/// `glassbox policy set RULE DECISION`.
pub fn set_cmd(rule: &str, decision: &str) -> anyhow::Result<ExitCode> {
    if Decision::parse(decision).is_none() {
        bail!("the decision must be observe, warn, guide, ask or block");
    }
    let dir = DataDir::resolve()?;
    let src = with_decision(&current_rules(&dir), rule, decision);
    let checked =
        glassbox_store::canary::with_canaries(dir.root(), Some(src.clone())).unwrap_or_default();
    RuleSet::load(Some(&checked)).map_err(|e| anyhow::anyhow!("not changed: {e}"))?;
    write_rules(&dir, &src)?;
    println!(
        "{rule} is now `{decision}` in {}.",
        rules_path(&dir).display()
    );
    print_refresh();
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_keep_comments_and_replace_entries() -> Result<(), String> {
        let src = "# my rules\npreset = \"strict\"\n\n[decisions]\n# keep me\n\"secret-read.ssh\" = \"warn\"\n\n[fail]\nblock = \"open\"\n";
        let a = with_preset(src, "developer-safe");
        assert!(a.starts_with("preset = \"developer-safe\"\n"));
        assert_eq!(a.matches("preset =").count(), 1);
        assert!(a.contains("# my rules") && a.contains("# keep me"));
        let b = with_decision(&a, "secret-read.ssh", "block");
        assert!(b.contains("\"secret-read.ssh\" = \"block\""));
        assert!(!b.contains("\"secret-read.ssh\" = \"warn\""));
        assert!(b.contains("[fail]\nblock = \"open\""), "{b}");
        RuleSet::load(Some(&b)).map_err(|e| e.to_string())?;
        let c = with_decision("", "rce.eval", "ask");
        assert_eq!(c, "[decisions]\n\"rce.eval\" = \"ask\"\n");
        RuleSet::load(Some(&c)).map_err(|e| e.to_string())?;
        Ok(())
    }
}
