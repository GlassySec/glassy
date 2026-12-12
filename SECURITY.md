# Security policy

helmlock records everything a coding agent does, so it holds sensitive data (prompts, code, command output, and any secrets that appeared in them) and must handle hostile input (transcript content is attacker-controlled). Security reports are very welcome.

## Reporting a vulnerability

**Please don't open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub instead: go to the repository's **Security** tab → **Report a vulnerability**. Only the maintainers can see the report, and we can work on a fix and an advisory with you there. If you can't use GitHub, email **security@helmlock.dev**.

Please include:
- what's affected (component, version or commit) and the impact;
- steps to reproduce, ideally with **synthetic** data. Never send real transcripts, credentials or other personal data;
- any suggested fix.

What to expect: this is a small open-source project, maintained on a best-effort basis. We aim to acknowledge reports within **7 days**, to agree on a disclosure timeline with you, and to credit you in the advisory unless you'd rather not be named.

## Supported versions

helmlock is pre-1.0. Only the **latest release** (and `main`) gets security fixes.

## Scope

In scope, for example:
- **The local server:** authentication (the sign-in token and cookie), Host/Origin/fetch-site checks, CSRF, DNS rebinding, and anything that lets another website or another local user read or change helmlock data.
- **Rendering hostile content:** XSS or HTML/script injection in the web UI or in HTML exports, and terminal escape injection in CLI output.
- **Redaction failures:** secrets in a format helmlock claims to redact that appear in previews, search, risk explanations or redacted exports.
- **The data directory:** files readable by other users of the machine, and unsafe permissions on the database, signing key or hook spool.
- **The hook:** anything that makes `helmlock hook` block or break the agent, write outside the spool directory, or execute input.
- **`setup claude-code`:** damaging or leaking Claude Code settings.
- **Tamper evidence:** ways to change the recorded history that `helmlock verify` doesn't detect, beyond the documented limits below.
- **Supply chain:** issues in our build, release or dependency configuration.
- **The team server (preview, `helmlock server`):** sign-in, sessions and CSRF; one user or organization seeing another's data; bypassing the access log; anything that lets a member read beyond their role (`docs/team-server.md`).

Out of scope (documented limitations, not vulnerabilities):
- **Someone with full control of your machine or user account** can read the database and rewrite the ledger together with its local signing key. Local checkpoints detect partial or accidental tampering, not a determined local attacker. See "Tamper evidence, honestly" in the README.
- **Deleting the newest records** after the last signed checkpoint is detected only once a later checkpoint exists (`verify` reports how many records are uncovered).
- **Redaction is pattern-based.** Secrets in unrecognized formats can appear in previews. Raw records always contain everything and stay on your machine.
- Exit codes shown in the UI are best-effort (Claude Code doesn't record them).

## How helmlock protects your data

- **Local only:** no telemetry, and no network access other than the loopback UI on `127.0.0.1`.
- **Private data directory:** mode 0700/0600 on Unix; on Windows a protected ACL limited to your account (plus SYSTEM and Administrators, who can take any file anyway).
- **Strict web security:** a per-launch sign-in token exchanged for an `HttpOnly; SameSite=Strict` cookie, an exact `Host` allowlist, `Origin` and `Sec-Fetch-Site` checks, a strict Content-Security-Policy, and no raw HTML rendering anywhere.
- **Self-contained HTML exports** with a hash-based CSP and no network access.

More detail: [README](README.md#privacy-what-is-stored-and-where), [docs/api.md](docs/api.md) and [DECISIONS.md](DECISIONS.md).
