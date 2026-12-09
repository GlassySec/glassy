//! `glassbox evidence export|verify` (Phase C, C9): signed evidence
//! bundles (`docs/evidence-format.md`), verifiable offline with
//! `glassbox-verify` or `verify.html`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use glassbox_store::evidence::Scope;

#[derive(Debug, Subcommand)]
pub enum EvidenceCmd {
    /// Export a signed bundle for one session or the last N days.
    Export {
        #[arg(long, conflicts_with = "days")]
        session: Option<String>,
        #[arg(long)]
        days: Option<u64>,
        /// Write here instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Check a bundle (the same check as `glassbox-verify`).
    Verify { path: PathBuf },
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn run(cmd: EvidenceCmd) -> anyhow::Result<ExitCode> {
    match cmd {
        EvidenceCmd::Export {
            session,
            days,
            output,
        } => {
            let now = now_ms();
            let scope = match (session, days) {
                (Some(s), _) => Scope::Session(s),
                (None, Some(d)) => Scope::Range {
                    from: now
                        .saturating_sub(i64::try_from(d).unwrap_or(0).saturating_mul(86_400_000)),
                    to: now,
                },
                (None, None) => anyhow::bail!("give --session ID or --days N"),
            };
            let mut store = crate::open_store()?;
            let bundle = store
                .evidence(&scope, now)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let text = serde_json::to_string_pretty(&bundle)?;
            match output {
                Some(p) => {
                    std::fs::write(&p, text)?;
                    eprintln!(
                        "Wrote {} ({} ledger records), signed by device key {}.",
                        p.display(),
                        bundle["manifest"]["counts"]["records"],
                        bundle["signature"]["key_id"].as_str().unwrap_or("")
                    );
                }
                None => println!("{text}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        EvidenceCmd::Verify { path } => {
            let bundle: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            match glassbox_verify::verify(&bundle) {
                Ok(r) => {
                    println!(
                        "VERIFIED: ledger records {}..{} ({} records), {} checkpoints, {} receipts ({} signed), {} events. Device key {}.",
                        r.first_seq,
                        r.last_seq,
                        r.records,
                        r.checkpoints,
                        r.receipts,
                        r.signed_receipts,
                        r.events,
                        r.key_id
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    println!("NOT VERIFIED: {e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
    }
}
