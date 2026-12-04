# Development environment

All development (builds, installs, tests and agent work) happens inside an
isolated dev container. The container is **for development only**. The
`glassbox` binary never depends on it, and CI builds and installs natively on
Linux, macOS and Windows without Docker.

## What's in the container

| | |
|---|---|
| Base | `debian:trixie-slim`, pinned by digest |
| Rust | 1.100.1 via rustup (clippy, rustfmt). rustup-init is sha256-verified. |
| Node | 24 LTS from the official tarball, sha256-verified |
| pnpm | 12.23.0 via corepack, pinned with a hash in `web/package.json` |
| Claude Code | 2.1.332, auto-update disabled. Bump it in the Dockerfile. |
| GitHub CLI | `gh` 2.106.0, sha256-verified. Not logged in by default (see "GitHub CLI" below). |
| PostgreSQL | Debian's `postgresql` package, for testing the team server's Postgres backend. **Nothing runs by default:** tests start a throwaway server in a temp folder (binaries in `/usr/lib/postgresql/<version>/bin`). Installed at image build, so the firewall needs no change. |
| User | `dev` (non-root, **no sudo**) |
| Network | default-deny firewall with an allowlist (see below; off by default in Codespaces) |

Versions live as `ARG`s at the top of `.devcontainer/Dockerfile`.

## Opening the project

The container works the same way with local Docker on Linux, macOS and Windows (WSL 2), and in GitHub Codespaces. It needs no personal configuration: by default it mounts no host data and runs the firewall (except in Codespaces; see below).

### Local Docker (VS Code)

1. **Prerequisites**
   - Docker (Docker Desktop, or Docker Engine on Linux). On Windows, enable WSL integration for your distro.
   - VS Code with the *Dev Containers* extension.
2. **Clone the repo.** On Windows, clone it inside WSL (for example `~/projects/glassbox`), not under `/mnt/c`, for good file-system performance.
3. **Open it in the container**
   ```bash
   code ~/projects/glassbox
   ```
   Then run **Dev Containers: Reopen in Container**. The first build takes a few minutes. When it finishes, `post-create.sh` prints each tool's version, the firewall state, and `ready`.
4. **First steps inside the container**
   ```bash
   cd web && pnpm install --frozen-lockfile
   cd .. && cargo test --workspace
   pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test
   ```

### GitHub Codespaces

Create a codespace from the repo ("Code → Codespaces"). Codespaces builds the same `compose.yaml`. `host-init.sh` runs on the codespace VM and detects Codespaces, so:

- **The firewall is off by default.** See [Firewall in Codespaces](#firewall-in-codespaces).
- There are no host transcripts. `/host-claude/projects` is an empty placeholder. To try the importer on real data in a codespace, run Claude Code there and use `GLASSBOX_CLAUDE_DIR=$HOME/.claude`.

`GLASSBOX_IN_CONTAINER=1` is set in the container in both cases. The rules in `CLAUDE.md` use it so that agents only run toolchain commands here. Product code never reads it.

## Local settings (`.devcontainer/local.env`)

Personal dev-container settings go in **`.devcontainer/local.env`**. That file is git-ignored, so never force-add it. Copy `.devcontainer/local.env.example` to start. `host-init.sh` reads `KEY=value` lines from it without executing it. An environment variable of the same name, set on the host before the container is created, takes precedence.

| Setting | Default | Meaning |
|---|---|---|
| `GLASSBOX_HOST_CLAUDE_PROJECTS` | unset (empty placeholder) | Host folder with Claude Code transcripts to mount read-only. See [Host transcripts](#host-transcripts-optional-read-only). |
| `GLASSBOX_FIREWALL` | `on`, or `off` in Codespaces | `on` or `off`. See [Network firewall](#network-firewall). |

Changes take effect on the next **Dev Containers: Rebuild Container** (or a container restart).

## Network firewall

The container starts as root only long enough for `container-init.sh` to run
`init-firewall.sh`. VS Code and terminals then attach as `dev`, who has no sudo
and no network capabilities.

How the firewall works:
- Outbound is **default-deny**, for IPv4 and IPv6.
- Allowed:
  - loopback
  - DNS to the container's resolver
  - established connections
  - TCP 443 and 80 to the IPs of the domains in `.devcontainer/allowlist.txt`, plus GitHub's published CIDRs.
- Blocked: everything else, including SSH to any host, the host's LAN, and other ports to allowlisted hosts.
- It is controlled by `GLASSBOX_FIREWALL` (`on` by default; `off` by default in Codespaces). See [Local settings](#local-settings-devcontainerlocalenv).
- The script checks itself at startup: `example.com` must be blocked, and the GitHub, crates.io, npm and Anthropic endpoints must be reachable. **If the firewall can't be applied, the container stops** (it fails closed).
- A background loop re-resolves the allowlist every 10 minutes and only adds IPs. CDN-hosted registries rotate their addresses.

Check that it's active:
```bash
curl -sS https://example.com          # should fail: "Connection refused" / rejected
curl -sSI https://index.crates.io/config.json | head -1   # should print HTTP/2 200
```

**To allow a domain:**
1. Add the domain to `.devcontainer/allowlist.txt` (one per line, with a comment saying why).
2. Run **Dev Containers: Rebuild Container**.

The allowlist is copied into the image, so editing the file has no effect until a rebuild. A process inside the container therefore can't widen it just by editing the file. Review changes to `.devcontainer/` like any other code.

Known limitations:
- DNS-based allowlisting follows IP changes only on the refresh interval.
- Data could in principle leave through DNS queries.
- Anything you allow is reachable by everything in the container, including an agent.

### Firewall in Codespaces

In Codespaces the firewall is **off by default**. The VS Code server inside a codespace has to reach GitHub's port-forwarding tunnel and service hosts. Those are wildcard, frequently changing domains that a DNS-resolved IP allowlist can't cover reliably. Since the firewall fails closed, turning it on could stop the codespace from starting or connecting. `post-create.sh` prints `WARN firewall is OFF` so the state is never silent.

A codespace is already an isolated, disposable VM with no access to your machine. Still, without the firewall an agent in it can reach any host. Keep secrets out of the codespace, and treat agent output with care.

- **To try the firewall in a codespace anyway:** add a [Codespaces secret or variable](https://docs.github.com/en/codespaces/managing-your-codespaces/managing-your-account-specific-secrets-for-github-codespaces) `GLASSBOX_FIREWALL=on` for this repo, then rebuild. This hasn't been tested in Codespaces. If the codespace fails to start, remove the setting and rebuild.
- **To turn the firewall off locally** (not recommended), set `GLASSBOX_FIREWALL=off` in `.devcontainer/local.env` and rebuild.

## Volumes

Caches and state live in named Docker volumes. They survive rebuilds, and they are kept off the bind-mounted project folder.

| Volume | Mounted at | Contents |
|---|---|---|
| `cargo-registry` | `~/.cargo/registry` | crates.io downloads |
| `cargo-git` | `~/.cargo/git` | git dependencies |
| `cargo-target` | `/cache/cargo-target` | build output (`CARGO_TARGET_DIR`) |
| `node-modules` | `/workspaces/blackbox/web/node_modules` | installed packages |
| `pnpm-store` | `/cache/pnpm-store` | pnpm content store |
| `claude-config` | `~/.claude` | Claude Code login and settings (`CLAUDE_CONFIG_DIR`) |
| `shell-history` | `~/.shell-history` | bash history |

Docker prefixes the volume names with the compose project, `blackbox-dev`.
List them with:
```bash
docker volume ls --filter name=blackbox-dev
```

Reset a single cache (stop the container first), for example:
```bash
docker volume rm glassbox-dev_cargo-target
```

Reset everything: close VS Code's container window, then
`docker compose -p blackbox-dev down -v`. Or use **Dev Containers: Rebuild
Without Cache** to also rebuild the image. Removing `claude-config` logs Claude
Code out.

> pnpm's store and `node_modules` are on different volumes, so pnpm copies
> files instead of hard-linking them. `post-create.sh` warns if pnpm isn't
> using `/cache/pnpm-store`.

## Host transcripts (optional, read-only)

**Opt-in.** By default an empty placeholder is mounted at `/host-claude/projects`, and nothing from your machine is visible in the container. To test imports against your own Claude Code transcripts, point the container at the host folder. Use the path as the Docker host sees it: in WSL, for example, `/mnt/c/Users/<you>/.claude/projects`.

```bash
# .devcontainer/local.env  (git-ignored)
GLASSBOX_HOST_CLAUDE_PROJECTS=/path/to/.claude/projects
```

Then rebuild the container. Alternatively, export `GLASSBOX_HOST_CLAUDE_PROJECTS` in the host shell you launch VS Code from.

- The folder is mounted **read-only** at `/host-claude/projects`. `GLASSBOX_CLAUDE_DIR=/host-claude` points the importer there.
- If the configured folder doesn't exist, `host-init.sh` warns and mounts the empty placeholder. The build never fails. The resolved path is written only to the git-ignored `.devcontainer/.env`.
- Only the `projects` folder is mounted, never the rest of `~/.claude`, which holds credentials.
- **Never commit anything from `/host-claude`.** Fixtures are synthetic (see `CLAUDE.md`).

To test against the container's own Claude Code sessions instead, run with
`GLASSBOX_CLAUDE_DIR=$HOME/.claude`.

## What is deliberately *not* in the container

- Your host home directory, `~/.ssh`, cloud credentials, or the Docker socket.
- SSH agent forwarding. Use HTTPS for git. You push from the host yourself.
- sudo for the `dev` user.

## Native Windows testing

Use this **only when explicitly requested**, for example to check Windows-specific behavior such as data-dir ACLs or paths. Run it from a normal PowerShell on Windows that has Rust (stable MSVC), the VS Build Tools C++ workload, Node 24 and pnpm installed:

```powershell
cd C:\path\to\glassbox
cargo test --workspace
cd web; pnpm install --frozen-lockfile; pnpm lint; pnpm typecheck; pnpm test
```

CI runs the same native checks on Windows, macOS and Linux on every push.

## GitHub CLI (optional)

`gh` is installed but **not logged in**. To let an agent read CI results or manage pull requests, open a terminal in the container and run `gh auth login`. Use a **fine-grained token** limited to this repository, with *Actions: read* and *Pull requests: read and write*. The token is stored in `~/.config/gh` inside the container, not in a volume, so a rebuild logs it out. Anything running in the container can use it while it's there. `gh auth logout` removes it.
