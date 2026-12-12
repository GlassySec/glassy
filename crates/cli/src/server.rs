//! `helmlock server …`: run and administer a team server (V1 B2).
//!
//! The database comes from `HELMLOCK_DATABASE_URL` only (never a flag), so a
//! database password doesn't end up in shell history or `ps` output.
//! Passwords for new users are read from standard input, one line.

use std::io::BufRead;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Subcommand, ValueEnum};
use helmlock_core::product;
use helmlock_server::team::{self, TeamConfig, TeamState};
use helmlock_store::crypto::MasterKey;
use helmlock_store::team::{Control, DestinationKind, Role};

#[derive(Debug, Subcommand)]
pub enum ServerCmd {
    /// Create the master key file (encryption at rest). Keep it outside the
    /// database and back it up: without it, stored content is unreadable.
    InitKey {
        /// Where to write it (refuses to overwrite).
        path: PathBuf,
    },
    /// Serve the team UI and API. Put a TLS-terminating proxy in front.
    Run {
        /// Address to listen on (default 127.0.0.1:8080; env HELMLOCK_LISTEN).
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// The URL browsers use, e.g. https://helmlock.example.com (an https URL
        /// marks cookies Secure; requests from any other origin are refused).
        /// Env HELMLOCK_PUBLIC_URL.
        #[arg(long)]
        public_url: Option<String>,
        /// Let alert and export destinations be private or loopback addresses
        /// (and plain http), e.g. an internal collector. Off by default (env
        /// HELMLOCK_ALLOW_PRIVATE_DESTINATIONS).
        #[arg(long)]
        allow_private_destinations: bool,
    },
    /// Create a user. Reads the password (12+ characters) from standard input.
    AddUser {
        #[arg(long)]
        email: String,
        #[arg(long)]
        name: String,
    },
    /// Create an organization (id: a-z, 0-9 and _, up to 40 characters).
    AddOrg {
        id: String,
        #[arg(long)]
        name: String,
    },
    /// Add a user to an organization, or change their role.
    AddMember {
        #[arg(long)]
        org: String,
        #[arg(long)]
        email: String,
        #[arg(long, value_enum, default_value_t = RoleArg::Member)]
        role: RoleArg,
    },
    /// Create a project: the sessions of one git repository.
    AddProject {
        #[arg(long)]
        org: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        /// The repository as sessions record it, e.g. github.com/acme/web.
        #[arg(long)]
        git_repo: String,
    },
    /// Let a member see all sessions of a project.
    AddProjectMember {
        #[arg(long)]
        org: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        email: String,
    },
    /// Keep an organization's sessions for N days (`--days 0` keeps them
    /// forever). Older sessions and their content are deleted hourly.
    SetRetention {
        #[arg(long)]
        org: String,
        #[arg(long)]
        days: i32,
    },
    /// Apply every organization's retention policy now.
    ApplyRetention,
    /// Send an organization's findings somewhere: `slack` (an incoming-webhook
    /// URL; alerts), `webhook` (HMAC-signed JSON; alerts) or `otlp` (an
    /// OTLP/HTTP logs endpoint, e.g. https://collector.example.com/v1/logs;
    /// every finding).
    AddDestination {
        #[arg(long)]
        org: String,
        #[arg(long, value_enum)]
        kind: KindArg,
        /// The URL (read from standard input if omitted, to keep tokens out of
        /// shell history).
        #[arg(long)]
        url: Option<String>,
        /// Alerts at or above this severity (secret exposures and high-confidence
        /// injections always alert).
        #[arg(long, value_enum, default_value_t = SeverityArg::High)]
        min_severity: SeverityArg,
        /// Allow a private or loopback address (must match the server setting).
        #[arg(long)]
        allow_private: bool,
    },
    /// List an organization's destinations (URLs are not shown).
    ListDestinations {
        #[arg(long)]
        org: String,
    },
    RemoveDestination {
        #[arg(long)]
        org: String,
        #[arg(long)]
        id: String,
    },
    /// Print an organization's access log (newest first).
    AccessLog {
        #[arg(long)]
        org: String,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    /// The organization's signed policy: publish a version, show the
    /// current one, or print the key laptops pin at login.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
    /// Developers' exemption requests: list, grant or deny.
    Exemptions {
        #[command(subcommand)]
        cmd: ExemptionsCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Publish a policy file (`rules.toml` format) as the organization's
    /// floor: laptops can make its rules stricter, never weaker.
    Push {
        #[arg(long)]
        org: String,
        /// The policy file (`-` reads standard input).
        file: PathBuf,
        /// Forbid `helmlock pause` on members' computers.
        #[arg(long)]
        no_pause: bool,
    },
    /// Print the current version.
    Show {
        #[arg(long)]
        org: String,
    },
    /// Print the policy key and its fingerprint (members compare it with
    /// the one `helmlock login` shows).
    Key {
        #[arg(long)]
        org: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ExemptionsCmd {
    List {
        #[arg(long)]
        org: String,
    },
    /// Grant a pending request: publishes a new signed policy version.
    Grant {
        #[arg(long)]
        org: String,
        id: String,
    },
    Deny {
        #[arg(long)]
        org: String,
        id: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KindArg {
    Slack,
    Webhook,
    Otlp,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum RoleArg {
    Owner,
    Admin,
    Member,
}

impl From<RoleArg> for Role {
    fn from(r: RoleArg) -> Self {
        match r {
            RoleArg::Owner => Role::Owner,
            RoleArg::Admin => Role::Admin,
            RoleArg::Member => Role::Member,
        }
    }
}

fn database_url() -> anyhow::Result<String> {
    match product::env_var("HELMLOCK_DATABASE_URL") {
        Some(u) if !u.trim().is_empty() => Ok(u),
        _ => bail!(
            "set HELMLOCK_DATABASE_URL to the team server's Postgres, e.g. \
             'host=localhost user=helmlock dbname=helmlock' (see docs/team-server.md)"
        ),
    }
}

fn master_key() -> anyhow::Result<MasterKey> {
    // Containers often have no good place for a private file; accept the
    // key from the environment too (keep it out of shell history and logs).
    if let Some(hex) = product::env_var("HELMLOCK_MASTER_KEY")
        && !hex.trim().is_empty()
    {
        return MasterKey::from_hex(&hex).context("HELMLOCK_MASTER_KEY must be 64 hex characters");
    }
    let path = match product::env_var_os("HELMLOCK_MASTER_KEY_FILE") {
        Some(p) => PathBuf::from(p),
        _ => bail!(
            "set HELMLOCK_MASTER_KEY_FILE to the master key file (create one with `helmlock server init-key <path>`), or HELMLOCK_MASTER_KEY to its 64 hex characters"
        ),
    };
    MasterKey::load_file(&path)
        .with_context(|| format!("reading the master key {}", path.display()))
}

fn init_key(path: &std::path::Path) -> anyhow::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    writeln!(f, "{}", MasterKey::generate_hex()?)?;
    Ok(())
}

fn user_id(ctl: &Control, email: &str) -> anyhow::Result<String> {
    Ok(ctl
        .user_by_email(email)?
        .with_context(|| format!("no user {email}"))?
        .id)
}

pub fn run(cmd: ServerCmd) -> anyhow::Result<ExitCode> {
    if let ServerCmd::InitKey { path } = &cmd {
        init_key(path)?;
        println!(
            "wrote {}; set HELMLOCK_MASTER_KEY_FILE to this path and back the file up",
            path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let url = database_url()?;
    let ctl = Control::open(&url)
        .context("opening the team database")?
        .with_master_key(master_key()?);
    match cmd {
        ServerCmd::InitKey { .. } => {}
        ServerCmd::Run {
            listen,
            public_url,
            allow_private_destinations,
        } => {
            // The environment is read here, not by clap, so the old GLASSBOX_*
            // names still work (with a deprecation warning).
            let listen = match listen {
                Some(l) => l,
                None => product::env_var("HELMLOCK_LISTEN")
                    .unwrap_or_else(|| "127.0.0.1:8080".into())
                    .parse()
                    .context("HELMLOCK_LISTEN must be an address like 127.0.0.1:8080")?,
            };
            let public_url = public_url
                .or_else(|| product::env_var("HELMLOCK_PUBLIC_URL"))
                .context("set --public-url (or HELMLOCK_PUBLIC_URL)")?;
            let allow_private_destinations = allow_private_destinations
                || product::env_var("HELMLOCK_ALLOW_PRIVATE_DESTINATIONS").is_some_and(|v| {
                    !matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "0" | "false" | "no" | "off"
                    )
                });
            let origin = public_url.trim_end_matches('/').to_owned();
            if !(origin.starts_with("https://") || origin.starts_with("http://")) {
                bail!("--public-url must start with https:// (or http:// for local testing)");
            }
            if origin.starts_with("http://") {
                eprintln!(
                    "warning: {origin} is not HTTPS; cookies won't be marked Secure. Use HTTPS for real teams."
                );
            }
            let ctl = Arc::new(ctl);
            // Retention: once at start, then hourly.
            let retention = ctl.clone();
            std::thread::Builder::new()
                .name("helmlock-retention".into())
                .spawn(move || {
                    loop {
                        match retention.apply_all_retention() {
                            Ok(done) => {
                                for (org, r) in
                                    done.iter().filter(|(_, r)| r.sessions + r.blobs > 0)
                                {
                                    tracing::info!(
                                        org,
                                        sessions = r.sessions,
                                        blobs = r.blobs,
                                        "retention applied"
                                    );
                                }
                            }
                            Err(e) => tracing::warn!(error = %e, "retention failed"),
                        }
                        std::thread::sleep(std::time::Duration::from_secs(3600));
                    }
                })?;
            let state = TeamState::new(
                TeamConfig {
                    database_url: url,
                    public_origin: origin.clone(),
                    blobs: None,
                    allow_private_destinations,
                },
                ctl,
            );
            eprintln!("helmlock team server on http://{listen} (public URL {origin})");
            team::serve(state, listen)?;
        }
        ServerCmd::AddUser { email, name } => {
            eprintln!("Password for {email} (one line, 12+ characters):");
            let mut pw = String::new();
            std::io::stdin().lock().read_line(&mut pw)?;
            let pw = pw.trim_end_matches(['\r', '\n']);
            let user = ctl.create_user(&email, &name, pw)?;
            println!("created user {} ({})", user.email, user.id);
        }
        ServerCmd::AddOrg { id, name } => {
            ctl.create_org(&id, &name)?;
            println!("created organization {id}");
        }
        ServerCmd::AddMember { org, email, role } => {
            let uid = user_id(&ctl, &email)?;
            let role: Role = role.into();
            ctl.add_member(&org, &uid, role)?;
            println!("{email} is now {} of {org}", role.as_str());
        }
        ServerCmd::AddProject {
            org,
            id,
            name,
            git_repo,
        } => {
            ctl.add_project(&org, &id, &name, &git_repo)?;
            println!("created project {id} in {org}");
        }
        ServerCmd::AddProjectMember {
            org,
            project,
            email,
        } => {
            let uid = user_id(&ctl, &email)?;
            if ctl.role(&org, &uid)?.is_none() {
                bail!("{email} is not a member of {org}; add them first");
            }
            ctl.add_project_member(&org, &project, &uid)?;
            println!("{email} can now see project {project}");
        }
        ServerCmd::SetRetention { org, days } => {
            ctl.set_retention(&org, (days > 0).then_some(days))?;
            if days > 0 {
                println!("{org} keeps sessions for {days} days");
            } else {
                println!("{org} keeps sessions forever");
            }
        }
        ServerCmd::ApplyRetention => {
            for (org, r) in ctl.apply_all_retention()? {
                println!(
                    "{org}: deleted {} sessions and {} blobs",
                    r.sessions, r.blobs
                );
            }
        }
        ServerCmd::AddDestination {
            org,
            kind,
            url,
            min_severity,
            allow_private,
        } => {
            let url = match url {
                Some(u) => u,
                None => {
                    eprintln!("Destination URL (one line):");
                    let mut u = String::new();
                    std::io::stdin().lock().read_line(&mut u)?;
                    u.trim().to_owned()
                }
            };
            helmlock_server::alerts::check_url(&url, allow_private).map_err(anyhow::Error::msg)?;
            let kind = match kind {
                KindArg::Slack => DestinationKind::Slack,
                KindArg::Webhook => DestinationKind::Webhook,
                KindArg::Otlp => DestinationKind::Otlp,
            };
            let min = match min_severity {
                SeverityArg::Low => 2,
                SeverityArg::Medium => 3,
                SeverityArg::High => 4,
                SeverityArg::Critical => 5,
            };
            let (id, secret) = ctl.add_destination(&org, kind, &url, min)?;
            println!("added {} destination {id} to {org}", kind.as_str());
            if let Some(s) = secret {
                println!("signing secret (shown once; verify X-Helmlock-Signature with it): {s}");
            }
        }
        ServerCmd::ListDestinations { org } => {
            for d in ctl.destinations(&org)? {
                println!(
                    "{}\t{}\tmin severity {}",
                    d.id,
                    d.kind.as_str(),
                    d.min_severity
                );
            }
        }
        ServerCmd::RemoveDestination { org, id } => {
            if !ctl.remove_destination(&org, &id)? {
                bail!("no destination {id} in {org}");
            }
            println!("removed {id}");
        }
        ServerCmd::Policy { cmd } => match cmd {
            PolicyCmd::Push {
                org,
                file,
                no_pause,
            } => {
                let text = if file.as_os_str() == "-" {
                    let mut t = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)?;
                    t
                } else {
                    std::fs::read_to_string(&file)
                        .with_context(|| format!("reading {}", file.display()))?
                };
                let doc = ctl.push_policy(&org, &text, !no_pause, None)?;
                println!(
                    "published version {} of {org}'s policy ({} exemptions carried over{})",
                    doc.version,
                    doc.exemptions.len(),
                    if no_pause {
                        "; pausing is not allowed"
                    } else {
                        ""
                    }
                );
            }
            PolicyCmd::Show { org } => match ctl.current_policy(&org)? {
                None => println!("{org} has no published policy"),
                Some(doc) => {
                    println!(
                        "version {} (published {}), pausing {}",
                        doc.version,
                        helmlock_core::time::format_rfc3339_utc(doc.created_at),
                        if doc.allow_pause {
                            "allowed"
                        } else {
                            "not allowed"
                        }
                    );
                    for e in &doc.exemptions {
                        println!(
                            "exemption {}: {} in {} until {}",
                            e.id,
                            e.rule,
                            e.project.as_deref().unwrap_or("all projects"),
                            helmlock_core::time::format_rfc3339_utc(e.until)
                        );
                    }
                    print!("{}", doc.policy);
                }
            },
            PolicyCmd::Key { org } => {
                let key = ctl.policy_public_key(&org)?;
                println!(
                    "{key}\nfingerprint {}",
                    helmlock_core::org_policy::key_fingerprint(&key).unwrap_or_default()
                );
            }
        },
        ServerCmd::Exemptions { cmd } => match cmd {
            ExemptionsCmd::List { org } => {
                for r in ctl.exemption_requests(&org)? {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\tuntil {}\t{}",
                        r.id,
                        r.status,
                        r.user_id,
                        r.rule,
                        printable(r.project.as_deref().unwrap_or("all projects")),
                        helmlock_core::time::format_rfc3339_utc(r.until),
                        printable(&r.reason)
                    );
                }
            }
            ExemptionsCmd::Grant { org, id } => {
                if let Some(doc) = ctl.decide_exemption(&org, &id, true)? {
                    println!(
                        "granted {id}: published version {} of {org}'s policy",
                        doc.version
                    );
                }
            }
            ExemptionsCmd::Deny { org, id } => {
                ctl.decide_exemption(&org, &id, false)?;
                println!("denied {id}");
            }
        },
        ServerCmd::AccessLog { org, limit } => {
            for e in ctl.access_log(&org, limit)? {
                println!(
                    "{}\t{}\t{}\t{}",
                    helmlock_core::time::format_rfc3339_utc(e.ts),
                    e.user_id,
                    e.action,
                    e.target
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Text from a developer, without control characters (terminal escapes).
fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}
