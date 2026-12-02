# Naming

The product is **glassbox**: the command, UI, docs, data directory (`glassbox`) and environment variables (`GLASSBOX_*`). The **published package** will be **`glassbox-agent`** on crates.io and npm, because the bare name is taken on both. The working name before the rename (2026-12-03) was `blackbox`. See DECISIONS #81–82.

Nothing is published yet. Publishing is done by the maintainers; see [`MAINTAINER_TODO.md`](MAINTAINER_TODO.md).

## Compatibility with the old name (keep these)

- **Hook commands:** `setup` and `doctor` recognize `…/blackbox[.exe] hook` as well as `…/glassbox[.exe] hook`. Re-running `glassbox setup claude-code` replaces old hook entries instead of leaving dead ones (`crates/cli/src/setup.rs`).
- **Old data directory:** if the default data directory doesn't exist but the old `blackbox` one does, `glassbox`, `glassbox import` and `glassbox doctor` print how to move it (or point `GLASSBOX_DATA_DIR` at it). It's never moved automatically, because it holds the signing key (`DataDir::legacy_to_migrate`).
- **Old database file name:** a data directory that still holds `blackbox.db` (and no `glassbox.db`) is used as is, so moving the folder is enough (`DataDir::db_path`).
- **Dev container gate:** containers built before the rename set `BLACKBOX_IN_CONTAINER=1`. `CLAUDE.md` accepts either until the container is rebuilt.

## Still on the old name, on purpose

| What | Why it wasn't renamed | When to change it |
|---|---|---|
| GitHub repository `momo774/blackbox` (and `repository` in `Cargo.toml`, the README clone URL) | Only the maintainers can rename the repo. GitHub redirects old URLs afterwards. | After the repo is renamed: update `Cargo.toml` `repository`, the README clone commands, and `git remote set-url origin …`. |
| Dev container internals: compose project `blackbox-dev`, `workspaceFolder` `/workspaces/blackbox` | Renaming the compose project orphans the existing Docker volumes (Claude Code login in the container, build caches, shell history). Users never see these names. | Optional, any time: change `name:` in `.devcontainer/compose.yaml`, the `/workspaces/…` paths (compose, `devcontainer.json`, `container-init.sh`, docs), then rebuild and log in to Claude Code again. |
| History: `DECISIONS.md`, earlier commit messages | History isn't rewritten. | Never. |

## Renaming again

If the name changes again, `git grep -i glassbox` finds every place. Follow the same pattern:
- constants in `crates/core/src/product.rs`;
- crate and package names, plus `use` paths;
- environment variables;
- cookie, export and element names;
- web titles and keys;
- dev container variables;
- docs and CI.

Keep compatibility for the previous name as above (hooks, data directory, database file), add a `DECISIONS.md` entry, and check that the new package names are free on crates.io and npm right before publishing.
