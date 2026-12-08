# Handoff: where Phase C stands and how to pick it up

_Last updated: 2026-12-08, after C5. Read this first, then `docs/status.md`, `docs/plan-phase-c.md` and the end of `DECISIONS.md`._

## State

- **Branch `main`.** C3b is the latest milestone; check `git log` and the latest CI run before going on.
- **The working tree is clean.**
- **Phase C progress,** in the adopted order C1 → C4 → C2 → C3 → C6 → C7 → C5 → C9 → C8 → C10:

| Milestone | State | Decision | Main code |
|---|---|---|---|
| C1a/b/c: decisions, four agents, latency | done | #138–#140 | `crates/hooks/src/{lib,claude,agents}.rs`, `crates/cli/src/install.rs`, `crates/cli/examples/bench_hook.rs` |
| C4a: self-protection | done | #141 | `crates/core/src/guard.rs`, `crates/hooks/src/protect.rs` |
| C4b: hook integrity, watcher, enforcement gaps | done | #142 | `crates/cli/src/integrity.rs`, `crates/store/src/gaps.rs` |
| C2: provenance | done | #143 | `crates/core/src/context.rs`, `crates/hooks/src/context.rs`, `crates/store/src/context.rs` |
| C3a: approvals (`up` + `glassbox approve`) | done | #144 | `crates/core/src/approval.rs`, `crates/hooks/src/approval.rs`, `crates/cli/src/approve.rs` |
| C3b: Approvals page, notifications, inferred native answers, `ask_via` | done | #145 | `crates/server/src/approvals.rs`, `web/src/pages/ApprovalsPage.tsx`, `crates/cli/src/notify.rs` |
| C6: simulator and presets | done | #146 | `crates/core/rules/presets.toml`, `crates/store/src/simulate.rs`, `crates/cli/src/simulate.rs`, `web/src/pages/WhatIf.tsx` |
| C7a: SIEM framework | done | #147 | `crates/core/src/siem.rs`, `crates/store/src/siem.rs`, `crates/cli/src/sinks.rs` |
| C7b: SIEM destinations | done | #148 | `crates/cli/src/sinks.rs`, `crates/cli/src/syslog.rs`, `content/sentinel/` |
| C7c: Sigma detection pack | done | #149 | `content/`, `crates/core/tests/sigma.rs` |
| C5: install and coverage, Copilot CLI | done | #150 | `crates/cli/src/{install,discover}.rs`, `crates/hooks/src/coverage.rs` |
| **C9: evidence and conformance** | **next** | | see below |
| C8a/b, C10 | not started | | `docs/plan-phase-c.md` → Milestones |

User docs for what's built: `docs/enforcement.md`, `self-protection.md`, `bypass-catalog.md`, `provenance.md`, `approvals.md`.

## Next: C9 (evidence and conformance)

From the plan's C9 section: `glassbox evidence export` (one signed JSON bundle: manifest with section hashes in JCS signed Ed25519, ledger records and covering checkpoints, receipts, policy snapshots, redacted events, public keys); `crates/verify` (`glassbox-verify`, only `sha2`, `ed25519-dalek`, `serde_json` plus shared JCS and chain code); an offline `verify.html` (WebCrypto); `docs/evidence-format.md`; `glassbox canary add` (honeytoken files, `canary.read` and `canary.sent` rules, local only); `docs/aarm.md` (every AARM requirement mapped to a component and test, never claiming conformance). Then C8a and C8b (team policy, team approvals, managed installs) and C10 (the definition-of-done check).

## Waiting on the maintainer

- **`glassbox hook-fields --agent codex|cursor|gemini-cli`** output, to confirm the payload formats. It shows field names only, never values. The parsers to adjust are `codex_action`, `cursor_action` and `gemini_action` in `crates/hooks/src/agents.rs`; context folding for those agents reads `tool_response`, `tool_output`, `output` and `result`.
- **One manual run per real SIEM,** in C7b.
- **The repository was renamed on GitHub** (pushes print "This repository moved"; the old URL still redirects). Leave the remote and the docs alone unless the maintainer asks.

## Working rules (from `CLAUDE.md` and the maintainer)

- **Toolchain commands run only in the dev container.** Check `GLASSBOX_IN_CONTAINER=1` (or the older `BLACKBOX_IN_CONTAINER=1`).
- **Before every commit and push,** read `docs/PUBLIC_REPO_SAFETY.md`. Commit with `TZ=UTC` and the noreply identity `momo774 <momo774@users.noreply.github.com>`. The hooks must report `public-safety: clean`; never bypass them.
- **Never commit real data,** or anything from `/host-claude`. Fixtures are synthetic. Secret-shaped test values are built with `concat!` so the scanner never sees a literal.
- **Each milestone ends with** fmt, clippy (`-D warnings`), `cargo test --workspace`, `pnpm -C web lint && typecheck && test`, then README, CHANGELOG, status, plan, a DECISIONS entry (append-only), and a commit. Push when green. Let the pushed CI go green on all three OSes before the next push.
- **Never** publish packages, push tags or create releases.

## Gotchas learned the hard way

- **Perl substitutions:** never use `|` as the delimiter when the pattern contains `\|`, because it turns into alternation and inserts text at the start of the file. Use `/` or `#` as the delimiter, or the Edit tool. `s{...}{...}` breaks on unbalanced braces in Rust code.
- **The sandbox's `TMPDIR`** differs from CI's. Write tests that don't depend on temp-path shape.
- **Windows:**
  - An unquoted path with backslashes in a POSIX command gets its backslashes eaten, by bash and by the guard alike. Quote paths in tests.
  - `try_lock` needs read access on Windows. The spool append spun 2 s per call until that was fixed.
  - Hard links may be unsupported: key creation falls back to a rename.
- **The bench needs `--bins --examples`,** or it measures a stale binary.
- **`cargo fmt` after any path or text rewrite in tests:** CI fails `fmt --check` on lines that grew.
- **A new `Receipt` variant breaks exhaustive matches** in `crates/hooks/tests/claude.rs`. Use `_ =>`.
- **Adding a field to `RiskInput` or `Observation`** means updating every literal: grep for `inventory_changes:` or `receipts:` respectively.
