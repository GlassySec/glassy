//! `helmlock canary add|list|remove` (Phase C, C9): decoy credential files.
//! Reading one is a critical `canary.read` finding; sending its value is
//! `canary.sent`. Both observe by default like every rule; set them to
//! `block` to stop the action. Nothing phones home.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use helmlock_core::canary::{Canary, Kind};
use helmlock_store::DataDir;

#[derive(Debug, Subcommand)]
pub enum CanaryCmd {
    /// Write a decoy credential file and watch for it.
    Add {
        /// aws, env, ssh or npm (default aws).
        #[arg(long)]
        kind: Option<String>,
        /// Where to write it (default: a believable place in your home).
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// The canaries helmlock watches.
    List,
    /// Stop watching a canary and delete its file.
    Remove { id: String },
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn run(cmd: CanaryCmd) -> anyhow::Result<ExitCode> {
    let dir = DataDir::resolve()?;
    dir.ensure()?;
    let root = dir.root();
    let mut canaries = helmlock_store::canary::load(root);
    match cmd {
        CanaryCmd::Add { kind, path } => {
            let kind = match kind.as_deref() {
                None => Kind::Aws,
                Some(k) => Kind::parse(k)
                    .ok_or_else(|| anyhow::anyhow!("--kind must be aws, env, ssh or npm"))?,
            };
            let path = match path {
                Some(p) => p,
                None => directories::BaseDirs::new()
                    .ok_or_else(|| anyhow::anyhow!("can't find your home directory; pass --path"))?
                    .home_dir()
                    .join(kind.default_path()),
            };
            let path = if path.is_absolute() {
                path
            } else {
                std::env::current_dir()?.join(path)
            };
            let random = helmlock_hooks::random_bytes(48).map_err(|e| anyhow::anyhow!("{e}"))?;
            let random: [u8; 48] = random
                .try_into()
                .map_err(|_| anyhow::anyhow!("randomness"))?;
            let id = format!("can_{}", &helmlock_core::ids::sha256_hex(&random)[..12]);
            let (content, token) = helmlock_core::canary::generate(kind, &id, &random);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            // Never overwrite a real file.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&path).map_err(|e| {
                anyhow::anyhow!("can't create {} ({e}); pick another --path", path.display())
            })?;
            std::io::Write::write_all(&mut f, content.as_bytes())?;
            canaries.push(Canary {
                id: id.clone(),
                kind,
                path: path.to_string_lossy().into_owned(),
                token,
                created: now_ms(),
            });
            helmlock_store::canary::save(root, &canaries)?;
            println!(
                "Canary {id} written to {}.\nReading it is a critical finding (canary.read); sending its value is canary.sent. To stop either, run `helmlock policy set canary.read block`.",
                path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        CanaryCmd::List => {
            if canaries.is_empty() {
                println!("No canaries. Add one with `helmlock canary add`.");
            }
            for c in &canaries {
                println!("{}  {:?}  {}", c.id, c.kind, c.path);
            }
            Ok(ExitCode::SUCCESS)
        }
        CanaryCmd::Remove { id } => {
            let Some(pos) = canaries.iter().position(|c| c.id == id) else {
                anyhow::bail!("no canary {id}");
            };
            let c = canaries.remove(pos);
            // Delete the file only if it's still the canary helmlock wrote.
            if std::fs::read_to_string(&c.path).is_ok_and(|t| t.contains(&c.token)) {
                std::fs::remove_file(&c.path)?;
            }
            helmlock_store::canary::save(root, &canaries)?;
            println!("Removed canary {id}.");
            Ok(ExitCode::SUCCESS)
        }
    }
}
