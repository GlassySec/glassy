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
