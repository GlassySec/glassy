# Handoff: where Phase C stands and how to pick it up

_Last updated: 2026-12-08, after C3a. Read this first, then `docs/status.md`, `docs/plan-phase-c.md` and the end of `DECISIONS.md`._

## State

- **Branch `main`, pushed.** The last commit is C3a (`f5cfc88`), and CI is green on Linux, macOS and Windows (every job, including hook latency).
- **The working tree is clean.**
- **Phase C progress,** in the adopted order C1 → C4 → C2 → C3 → C6 → C7 → C5 → C9 → C8 → C10:

| Milestone | State | Decision | Main code |
|---|---|---|---|
| C1a/b/c: decisions, four agents, latency | done | #138–#140 | `crates/hooks/src/{lib,claude,agents}.rs`, `crates/cli/src/install.rs`, `crates/cli/examples/bench_hook.rs` |
| C4a: self-protection | done | #141 | `crates/core/src/guard.rs`, `crates/hooks/src/protect.rs` |
| C4b: hook integrity, watcher, enforcement gaps | done | #142 | `crates/cli/src/integrity.rs`, `crates/store/src/gaps.rs` |
| C2: provenance | done | #143 | `crates/core/src/context.rs`, `crates/hooks/src/context.rs`, `crates/store/src/context.rs` |
| C3a: approvals (`up` + `glassbox approve`) | done | #144 | `crates/core/src/approval.rs`, `crates/hooks/src/approval.rs`, `crates/cli/src/approve.rs` |
| **C3b: UI Approvals page, notifications** | **next** | | see below |
| C6, C7a/b/c, C5, C9, C8a/b, C10 | not started | | `docs/plan-phase-c.md` → Milestones |

User docs for what's built: `docs/enforcement.md`, `self-protection.md`, `bypass-catalog.md`, `provenance.md`, `approvals.md`.

## Next: C3b (informed approvals, part 2)

From the plan's "Approvals (C3)" section, minus what C3a did:

1. **Approvals page in the local UI.**
   - `GET /api/v1/approvals`, the pending requests. Read them with `glassbox_hooks::approval::pending(root, key, now)`; the server needs the data dir root and the approval key.
   - Live updates over the existing SSE stream (`/api/v1/stream`).
   - **The first state-changing local endpoint,** `POST /api/v1/approvals/{id}`. It needs the sign-in cookie and a CSRF defense (same-origin check plus a token). It refuses browsers reporting `navigator.webdriver`.
   - It answers with `approval::answer(.., channel "ui", ..)` and shows the code; the UI asks you to confirm it.
   - Raw HTML stays banned in `web/`: show every field as inert text.
2. **Desktop notification** from `up` when a request appears: macOS `osascript`, Linux `notify-send`, Windows toast through PowerShell. Best effort, no new dependency. The hook in `up`'s watch loop that prints new requests is in `crates/cli/src/main.rs` (search for `Approval needed`).
3. **Native-prompt outcome inference:** after a native `ask` (Claude Code, Cursor shell and MCP), record approved when the post-tool event arrives, and denied otherwise. Mark it **inferred** in an approval receipt.
4. **`ask_via = "native" | "glassbox" | "team"` per rule:** a `RuleDef` field, carried to the verdict, used in `agents::native_ask`.
5. **Done when** (from the plan): native ask in Claude Code; out-of-band approval for Codex **through the UI**; grants per scope; timeouts deny; forged answers refused; every answer in the ledger. Most of these are tested in `crates/hooks/tests/approvals.rs`; add a server test for the POST path and an e2e check if practical.

Then C6 (simulator and presets): the hero rule should be at `block` in the `developer-safe` preset.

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
