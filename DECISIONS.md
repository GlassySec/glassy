# Decisions

Choices not covered by the original brief. Newest last. Each entry: decision, why, alternatives.

1. **Ledger hashes observations, not merged events.** Each source observation (transcript line, hook payload) is appended to the hash chain; the `events` table is a mutable materialized view merged by dedupe key. Merging never invalidates `verify`.
2. **Raw source lines stored as zstd blobs at ingest.** Claude Code deletes old transcripts (`cleanupPeriodDays`); replay and `verify` must not depend on source files surviving.
3. **Secrets at rest: raw content only in blobs.** Previews and FTS rows are redacted before storage; "reveal" reads blobs locally.
4. **FTS5 trigram tokenizer.** Developers search substrings (`.env`, `id_rsa`, `rm -rf`) that unicode61 tokenization splits apart. Cost: larger index (measured in the benchmark); queries need ≥3 chars.
5. **Auth: per-launch token exchanged for an HttpOnly SameSite=Strict cookie.** Strips the token from the URL/history and works with EventSource (which can't set headers). Host/Origin checks on top.
6. **Hook writes to a per-session append-only spool file, installed with `"async": true`.** No DB locks or network in the agent's path; always exits 0.
7. **OTLP receiver deferred out of v0.1** (roadmap). `setup claude-code` installs the hook only and never touches OTEL settings.
8. **Shell parsing with brush-parser** (pure Rust, no C toolchain) plus a PowerShell tokenizer, with regex fallback when parsing fails.
9. **Product name is a single constant** plus Cargo/npm metadata; `blackbox` is likely taken on crates.io/npm — pick the published name before release.
10. **Exit codes are best-effort.** Claude Code transcripts have no exit-code field; it is parsed from the "Exit code N" prefix of tool_result text and labeled as such.
11. **Hand-rolled migrator on `PRAGMA user_version`** instead of refinery/sqlx. About 30 lines, forward-only, one transaction per migration, and it refuses databases newer than the build.
12. **SQLite `STRICT` tables and integer-ms timestamps.** Type errors surface early, and sorting and range filters stay cheap.
13. **Tool invocations are two events** (call + `tool_result`, linked by `parent_id`), matching the audit-trail draft's tool_call/tool_response. The UI joins them into one card.
14. **Event ids are 128-bit truncated SHA-256 of the dedupe key.** They are deterministic, so re-import and multi-source arrival are idempotent.
15. **Windows data-dir ACL is set with the built-in `icacls`, using the SID from `whoami /user`.** That keeps `forbid(unsafe_code)` and avoids pulling in a Win32 bindings crate. Inheritance is removed, and the current user gets full control, inherited by children.
16. **The ledger has UPDATE/DELETE-blocking triggers.** This guards against accidental mutation only. It is not a security boundary; `verify` is the real check.
17. **Lint bans `dangerouslySetInnerHTML` and `innerHTML` assignment** across the web app, since the UI renders hostile content.
18. **Web uses one `tsconfig.json` with `tsc --noEmit`** rather than project references. It's simpler, and Vite does the actual build.
