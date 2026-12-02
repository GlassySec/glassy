# Renaming the product

`blackbox` is a working name. When the final name is chosen, rename **everything** (command, docs, UI, data directory, environment variables) in one commit, following this list. Afterwards, `grep -ri blackbox` should only find history (`DECISIONS.md`, `CHANGELOG.md`) and the compatibility notes below.

## Checklist

1. **Product constants.** In `crates/core/src/product.rs`, set `NAME`, `QUALIFIER` and `ORGANIZATION` (these drive the data directory), and the env-var names `DATA_DIR_ENV` and `CLAUDE_DIR_ENV`.
2. **Crates.** Rename the package names in `crates/*/Cargo.toml` (`blackbox`, `blackbox-core`, …), the `[[bin]]` name and `default-run`, the workspace dependency keys in the root `Cargo.toml`, and every `use blackbox_*` path. Update `repository` once the GitHub repo is renamed.
3. **Environment variables.** Rename `BLACKBOX_DATA_DIR`, `BLACKBOX_CLAUDE_DIR`, `BLACKBOX_LOG` (in `crates/cli/src/main.rs`) and `BLACKBOX_BIN`/`BLACKBOX_API`/`BLACKBOX_E2E_*` (web e2e and the Vite proxy). Product code should read only the new names.
4. **Server and exports.**
   - The session cookie is named `blackbox_<port>` (`crates/server/src/lib.rs`).
   - The export file name is `blackbox-<id>.<ext>`, the HTML title says "blackbox export", and the HTML data element id is `blackbox-data`. Change the id in both `crates/server/src/export.rs` and `web/src/export/main.tsx`.
   - The `generator` field uses `product::NAME` automatically.
5. **Hook compatibility (important).** `setup::is_blackbox_hook` must keep recognizing the **old** `…/blackbox[.exe] hook` commands as well as the new name. Then `setup claude-code` replaces old hook entries instead of leaving dead ones, and `doctor` can say "points at the old binary".
6. **Data directory migration.** The data dir name changes with step 1. Either:
   - have the binary detect the old directory on first run and say how to move it (`mv` it, or set `<NEW>_DATA_DIR` to it); or
   - document the move in the README and CHANGELOG.

   Don't move it automatically: it holds the signing key and the database.
7. **Web.** `index.html` `<title>`, the header text in `web/src/App.tsx` and the export view, `Logo`, the localStorage key `blackbox.theme`, test fixtures and e2e expectations, and `name` in `web/package.json`.
8. **Dev container.** The compose project `blackbox-dev`, `workspaceFolder` `/workspaces/blackbox`, `BLACKBOX_IN_CONTAINER`, `BLACKBOX_FIREWALL`, `BLACKBOX_HOST_CLAUDE_PROJECTS[_RESOLVED]`, and `/etc/blackbox-firewall`. Also the CI guard step that greps for the dev-only variable, and the `CLAUDE.md` rules that mention it.
9. **Docs.** `README.md`, `CLAUDE.md`, `docs/*`, `.devcontainer/local.env.example`, and the CI workflow job names. Append a `DECISIONS.md` entry; don't rewrite old entries.
10. **Outside the repo** (done by the maintainers): rename the GitHub repository, then update `git remote set-url` and `Cargo.toml` `repository`. Make sure the package names are free on crates.io and npm right before publishing.
11. **Verify.** Run the full milestone checks, `scripts/check-public-safety.sh --history`, and `grep -ri blackbox` (only history and compatibility code should remain). Then do a manual `setup claude-code` over an install that has the old hook.
