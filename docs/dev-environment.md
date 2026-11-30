# Development environment

All development (builds, installs, tests and agent work) happens inside an
isolated dev container. The container is **for development only**. The
`blackbox` binary never depends on it, and CI builds and installs natively on
Linux, macOS and Windows without Docker.

## What's in the container

| | |
|---|---|
| Base | `debian:trixie-slim`, pinned by digest |
| Rust | 1.100.1 via rustup (clippy, rustfmt). rustup-init is sha256-verified. |
| Node | 24 LTS from the official tarball, sha256-verified |
| pnpm | 12.23.0 via corepack, pinned with a hash in `web/package.json` |
| Claude Code | 2.1.332, auto-update disabled. Bump it in the Dockerfile. |
| User | `dev` (non-root, **no sudo**) |
| Network | default-deny firewall with an allowlist (see below) |

Versions live as `ARG`s at the top of `.devcontainer/Dockerfile`.

## Opening the project

The repo lives in WSL for good file-system performance.

1. **Prerequisites**
   - Docker Desktop with WSL integration enabled for your distro.
   - VS Code with the *Dev Containers* extension.
2. **First-time clone into WSL** (from the Windows copy):
   ```bash
   git clone /mnt/c/path/to/blackbox ~/projects/blackbox
   ```
3. **Open and reopen in the container**
   ```bash
   code ~/projects/blackbox
   ```
   Then run **Dev Containers: Reopen in Container**. The first build takes a few minutes. When it finishes, `post-create.sh` prints each tool's version and `ready`.
4. **First steps inside the container**
   ```bash
   cd web && pnpm install      # first time: creates web/pnpm-lock.yaml (commit it)
   cd .. && cargo test --workspace
   pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test
   ```

`BLACKBOX_IN_CONTAINER=1` is set in the container. The rules in `CLAUDE.md` use it so that agents only run toolchain commands here. Product code never reads it.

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
docker volume rm blackbox-dev_cargo-target
```

Reset everything: close VS Code's container window, then
`docker compose -p blackbox-dev down -v`. Or use **Dev Containers: Rebuild
Without Cache** to also rebuild the image. Removing `claude-config` logs Claude
Code out.

> pnpm's store and `node_modules` are on different volumes, so pnpm copies
> files instead of hard-linking them. `post-create.sh` warns if pnpm isn't
> using `/cache/pnpm-store`.

## Read-only Claude Code transcripts

Your Windows Claude Code transcripts are mounted **read-only** at
`/host-claude/projects`, so you can test imports against real data.
`BLACKBOX_CLAUDE_DIR=/host-claude` points the importer there.

- **Default host path** (as WSL sees it): `/mnt/c/Users/<you>/.claude/projects`.
- **Override:** set `BLACKBOX_HOST_CLAUDE_PROJECTS` in your WSL shell before you open the folder, then rebuild:
  ```bash
  export BLACKBOX_HOST_CLAUDE_PROJECTS=/mnt/c/Users/<you>/.claude/projects
  code ~/projects/blackbox
  ```
- **If the folder doesn't exist**, `host-init.sh` prints a warning and mounts an empty placeholder instead. The build doesn't fail. `post-create.sh` repeats the warning.
- Only the `projects` folder is mounted, never the rest of `~/.claude`, which holds credentials.
- **Never commit anything from `/host-claude`.** Fixtures are synthetic (see `CLAUDE.md`).

To test against the container's own Claude Code sessions instead, run with
`BLACKBOX_CLAUDE_DIR=$HOME/.claude`.

## What is deliberately *not* in the container

- Your host home directory, `~/.ssh`, cloud credentials, or the Docker socket.
- SSH agent forwarding. Use HTTPS for git. You push from the host yourself.
- sudo for the `dev` user.

## Native Windows testing

Use this **only when explicitly requested**, for example to check Windows-specific behavior such as data-dir ACLs or paths. Run it from a normal PowerShell on Windows that has Rust (stable MSVC), the VS Build Tools C++ workload, Node 24 and pnpm installed:

```powershell
cd C:\path\to\blackbox
cargo test --workspace
cd web; pnpm install --frozen-lockfile; pnpm lint; pnpm typecheck; pnpm test
```

CI runs the same native checks on Windows, macOS and Linux on every push.
