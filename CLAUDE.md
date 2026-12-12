# CLAUDE.md: working on helmlock

helmlock is a local-first flight recorder and session replay for AI coding agents. It's a Rust workspace (`crates/`) that serves an embedded React UI (`web/`).

## Read these first, in order

(`README.md` is the public front page. Keep it accurate: update it whenever behavior, commands or milestone status change.)

0. **`docs/handoff.md`**: where Phase C stands, what's next, and the gotchas. Start here when resuming.
1. **`docs/plan.md`**: the approved v0.1 plan, with all revisions folded in, and the milestone list.
2. **`docs/status.md`**: what's done, what's next, transcript-format findings, gotchas, and open questions. Update it at the end of every milestone.
3. **`DECISIONS.md`**: every decision made so far. Append to it; don't rewrite history.

## Hard rules

1. **Toolchain commands run only inside the dev container.**
   - This covers `cargo`, `rustc`, `rustup`, `node`, `npm`, `npx`, `pnpm`, and every test, lint or build command.
   - Before running any of them, check that `HELMLOCK_IN_CONTAINER=1`, for example with `echo "$HELMLOCK_IN_CONTAINER"` or `printenv HELMLOCK_IN_CONTAINER`.
   - If it isn't set, **stop and tell the user** instead of running the command.
   - Transitional: containers built before the renames set `GLASSBOX_IN_CONTAINER=1` (before 2026-12-12) or `BLACKBOX_IN_CONTAINER=1` (before 2026-12-03) instead. Accept any of the three until the container is rebuilt.
   - The one exception is native Windows testing, and only when the user explicitly asks for it in that conversation. See `docs/dev-environment.md`.
2. **No new dependencies without justification.** Before adding a crate or package, say what it's for and why a smaller option won't do: the standard library, an existing dependency, or a few lines of code. Record lasting choices in `DECISIONS.md`.
3. **Never commit real data.**
   - That means real transcripts, secrets, keys, databases, or anything from `/host-claude`.
   - `/host-claude` is **read-only test input**: read it to learn formats or to smoke-test imports, but never copy it into the repo, fixtures, snapshots, logs, or commit messages.
   - Test fixtures are always synthetic.
4. **Never push to a remote or publish packages** (crates.io, npm, releases, tags). The user does that.
5. **`HELMLOCK_IN_CONTAINER` is a dev-only gate.** Product code (`crates/`, `web/src/`) must never read it, and CI enforces this. Product behavior must be identical inside and outside the container.
6. **Public-repo safety on every commit and push.** This repository is public. Before **every** commit and **every** push, read `docs/PUBLIC_REPO_SAFETY.md` and follow its checklists: zero secrets and zero personal or real-data-derived information, including in commit messages. Commit with the repo's noreply identity and `TZ=UTC`. `scripts/check-public-safety.sh` (run by the local pre-commit and pre-push hooks) must report `clean`. Never bypass the hooks.

## Workflow

- Work in milestones (see `DECISIONS.md` and the plan the user approved). Each milestone ends with:
  1. `cargo fmt --all`
  2. `cargo clippy --workspace --all-targets -- -D warnings`
  3. `cargo test --workspace`
  4. `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test`
  5. update `README.md` (status, what works, commands, roadmap checkboxes) and `docs/status.md`
  6. read `docs/PUBLIC_REPO_SAFETY.md`, then a local git commit with a clear message (`TZ=UTC`; the pre-commit hook must report clean)
- When something isn't specified, choose the simpler and safer option and note it in `DECISIONS.md`.
- The web package manager is **pnpm**, never npm. Dependency build scripts are blocked by default (`web/pnpm-workspace.yaml`).

## Map

- `crates/core`: event model, dedupe keys, and later risk rules, redaction and the hash chain. Pure logic.
- `crates/ingest`: source adapters (`SourceAdapter`). Claude Code transcripts and hooks; Codex and Cursor are stubs.
- `crates/store`: SQLite (WAL, FTS5 trigram), migrations, the data dir with restrictive permissions.
- `crates/server`: axum API, SSE, and the embedded UI.
- `crates/cli`: the `helmlock` binary.
- `web/`: React, TypeScript, Vite, Tailwind, shadcn conventions. Raw HTML rendering is banned by lint, because transcript content is hostile.
- Docs: `docs/event-schema.md`, `docs/api.md`, `docs/dev-environment.md`, `DECISIONS.md`, `docs/RENAMING.md`, and `docs/MAINTAINER_TODO.md` (the user's release checklist: keep it current).

## Environment notes

- In the container, `HELMLOCK_CLAUDE_DIR=/host-claude` points the importer at `/host-claude/projects`. Host transcripts are **opt-in** (`.devcontainer/local.env`, see `docs/dev-environment.md`), so it is often an empty placeholder. Outside the container the importer defaults to the normal Claude Code directory.
- The container firewall is default-deny (unless `HELMLOCK_FIREWALL=off`, the Codespaces default). If a command fails on the network, the domain is probably not allowlisted. Tell the user instead of working around it. Only the user edits `.devcontainer/allowlist.txt` and rebuilds.
