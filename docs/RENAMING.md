# Naming

The product is **helmlock**: the command, UI, docs, data directory (`helmlock`) and environment variables (`HELMLOCK_*`).

| What | Name |
|---|---|
| Website, docs | https://helmlock.dev, https://helmlock.dev/docs |
| Repository | https://github.com/helmlock/helmlock |
| Contacts | security@helmlock.dev, support@helmlock.dev |
| Crate | `helmlock` (binary `helmlock`), plus the workspace crates `helmlock-core`, `helmlock-ingest`, `helmlock-store`, `helmlock-hooks`, `helmlock-server`, `helmlock-verify` |
| npm | `helmlock` (the main package). `create-helmlock` is reserved for the onboarding package (built later). Per-platform packages go under the `@helmlock` scope. |
| Homebrew | tap `helmlock/homebrew-tap`, formula `helmlock` (`brew install helmlock/tap/helmlock`) |
| Container image | `ghcr.io/helmlock/helmlock` |

**History:** the working name was `blackbox`. It became **glassbox** on 2026-12-03 (package `glassbox-agent`, DECISIONS #81–82), then **helmlock** on 2026-12-12 (DECISIONS #173). Nothing was ever published under the earlier names. Publishing is done by the maintainers; see [`MAINTAINER_TODO.md`](MAINTAINER_TODO.md).

## Compatibility with the earlier names (keep these)

`helmlock_core::product::LEGACY_NAMES` lists them, newest first (`glassbox`, `blackbox`). Code that recognizes an earlier name goes through it, `is_product_name` or `mentions_product`.

- **Environment variables:** every `HELMLOCK_*` variable falls back to its `GLASSBOX_*` name. Using the old name prints one line per variable and process: `helmlock: GLASSBOX_X is deprecated; set HELMLOCK_X instead`. The hook never prints it, because its stderr can reach the agent (`product::env_var_os`, `quiet_deprecations`). The new name wins when both are set. `blackbox` never had variables of its own.
- **Hook entries:** `install`, `setup` and `doctor` recognize `…/glassbox[.exe] hook` and `…/blackbox[.exe] hook` (any arguments) as well as `…/helmlock[.exe] hook`. Re-running `helmlock install` replaces them instead of leaving dead ones (`guard::is_helmlock_hook_command`).
- **Hook files named after the product:**
  - Copilot CLI reads every file in `~/.copilot/hooks/`, so `install` removes glassbox's entries from an old `glassbox.json` and deletes the file if nothing else is in it.
  - `install --managed` does the same for Claude Code's `managed-settings.d/glassbox.json` and Copilot's `policy.d/glassbox.json` (`install::retire_legacy`).
  - Gemini CLI's `hooksConfig.disabled` naming `glassbox` still counts as switching helmlock off.
- **Old data directory:** if the default helmlock data directory doesn't exist but an earlier name's (`glassbox`, then `blackbox`) does, `helmlock`, `helmlock import` and `helmlock doctor` print how to move it, or tell you to point `HELMLOCK_DATA_DIR` at it. It's never moved automatically, because it holds the signing key (`DataDir::legacy_to_migrate`).
- **Old database file name:** a data directory that holds `glassbox.db` or `blackbox.db` (and no `helmlock.db`) is used as is, so moving the folder is enough (`DataDir::db_path`). `purge` deletes all three names.
- **Self-protection:** agents are kept out of the helmlock data directory, and also out of earlier names' default data directories wherever they still exist (`DataDir::legacy_dirs`). The same goes for a project's `.glassbox` and `.blackbox` folders, an old Copilot `glassbox.json`, and the `glassbox`/`blackbox` commands and processes.
- **Evidence bundles:** new bundles say `"format": "helmlock-evidence"`. Both verifiers (`helmlock-verify` and `verify.html`) still accept `"glassbox-evidence"`; `crates/verify/tests/fixtures/legacy-glassbox-bundle.json` is the test.
- **Dev container gate:** containers built before a rename set `GLASSBOX_IN_CONTAINER=1` or `BLACKBOX_IN_CONTAINER=1`. `CLAUDE.md` accepts any of the three until the container is rebuilt. CI checks that product code reads none of them. `host-init.sh` still reads `GLASSBOX_HOST_CLAUDE_PROJECTS` and `GLASSBOX_FIREWALL` from `local.env`.

## Still on an earlier name, on purpose

| What | Why it wasn't renamed | When to change it |
|---|---|---|
| **Storage and crypto identifiers:** the team server's Postgres control schema `glassbox_control`, per-organization roles `glassbox_org_<id>`, the `glassbox.see_all`/`viewer`/`repos` settings in row-level security, the encryption labels `glassbox:org-key:…` and `glassbox:<purpose>:…`, and the MAC labels of approval, pause and session-context files and of team approval answers | Existing databases, encrypted content and files in data directories depend on these exact strings. Renaming them would make existing data unreadable or raise false tamper alarms. Nobody ever sees them. Each is marked in the code ("Storage identifier from before the rename"). | Never. A new storage format would need a migration that re-encrypts or re-signs everything. |
| Dev container internals: compose project `blackbox-dev`, `workspaceFolder` `/workspaces/blackbox` | Renaming the compose project orphans the existing Docker volumes (Claude Code login in the container, build caches, shell history). Users never see these names. | Optional, any time: change `name:` in `.devcontainer/compose.yaml` and the `/workspaces/…` paths (compose, `devcontainer.json`, `container-init.sh`, `docs/dev-environment.md`), then rebuild and log in to Claude Code again. |
| History: `DECISIONS.md`, earlier commit messages | History isn't rewritten. | Never. |

## Renaming again

If the name changes again:

1. **Find every place:** `git grep -i helmlock`.
2. **Rename, in this order:**
   - the constants in `crates/core/src/product.rs`: move the old name to the front of `LEGACY_NAMES`, and the old prefix into `LEGACY_ENV_PREFIX`;
   - crate and package names, plus `use` paths;
   - environment variables;
   - cookie, export and element names;
   - web titles and keys;
   - dev container variables;
   - packaging (`Cargo.toml` metadata, `dist-workspace.toml`, the Dockerfile labels, `release.yml`'s tap);
   - docs, CI and content (`content/`: Sigma rules and the Sentinel template).
3. **Don't touch the storage identifiers** in the table above. They keep their old strings.
4. **Keep compatibility** for the previous name as above: environment variables, hooks, hook files, data directory, database file, self-protection, evidence format.
5. **Finish up:**
   - Allow the new contact addresses in `scripts/check-public-safety.sh`, in their own commit.
   - Add a `DECISIONS.md` entry.
   - `git grep -i -E "<old names>"` should then show only compatibility code, kept identifiers, DECISIONS history and this file.
   - Check that the new package names are free on crates.io and npm right before publishing.
