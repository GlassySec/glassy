# Threat model: helmlock team server (V1 Phase B)

_Status: **accepted 2026-12-04** (milestone B0); the decisions at the end were made with the recommended options (DECISIONS #104). The local-only product (v0.2) is unchanged and keeps its own model (README "Privacy and security", `SECURITY.md`)._

## What the team server is

`helmlock server` is a self-hosted service that runs from the same binary and serves the same UI. Developers' laptops run `helmlock login` and then sync their recorded sessions to it, so a team can see one security overview, search across everyone's sessions, and get alerts. It stores data in Postgres (or SQLite for small installs) and blobs in S3-compatible storage. It never talks to anything except its storage and the alert/export destinations an admin configures.

```
 laptop (helmlock up)                          team server (helmlock server)
 transcripts ─► local store ─► sync outbox ──TLS──► ingest ─► Postgres / S3
   (raw stays local)   redaction + fingerprints    auth, org isolation, ledger checks
                                                   UI/API ◄── team members (browser)
                                                   alerts/exports ──► Slack, webhooks, OTLP
```

## Assets

| Asset | Why it matters |
|---|---|
| **Session content** (commands, file contents, prompts, tool output: redacted previews) | Proprietary code, internal hostnames and infrastructure details. Even redacted, it is sensitive. |
| **Secrets** | Redaction is pattern-based, so a secret in an unknown format can survive into previews. Fingerprints of known secrets are stored. |
| **Raw records** | Unredacted transcripts. **Recommended: never synced** (decision 2). |
| **Credentials** | User passwords, device tokens, session cookies, the server's master key, per-org data keys, alert webhook URLs (which often embed tokens). |
| **Integrity of the record** | The value of an audit tool is that its record can be trusted: each device's hash chain and checkpoints. |
| **The access log** | Who viewed or exported what. It is evidence in its own right. |
| **Availability** | Agents keep running if the server is down, but the team loses visibility. |

## Trust boundaries

1. **The laptop:** trusted for its own data only. The server never trusts what a device says about other devices or other orgs.
2. **The network between laptop and server:** untrusted. TLS is required.
3. **The server process:** trusted with what it stores. The design limits what a compromised server can learn: no raw records, no secret values, and data encrypted per org.
4. **The storage backends** (Postgres, S3): see only ciphertext for content columns and blobs (decision 4).
5. **The browser of a team member:** sees what that user's role allows. Content shown there is hostile (prompt injection, XSS).
6. **Alert and export destinations:** receive only what the admin configures, redacted.

## Attackers and mitigations

### 1. Hostile content in sessions (the most likely attacker)

An agent read a web page, an issue or a README written by an attacker, and that text is now in the record. It may contain markup, scripts, terminal escapes, or prompt injection aimed at **people or LLM tools that read helmlock's output**.

- **Mitigations (existing, kept):**
  - Content is never rendered as HTML.
  - The UI has a strict CSP.
  - Exports are inert (hash-pinned CSP, escaped JSON data).
  - Terminal output is stripped of control characters.
- **New:**
  - **Alerts and webhooks:** escape Slack mrkdwn and link syntax, cap length, and never include raw output, only rule, severity, session and a link.
  - **OTLP and webhook exports:** carry redacted previews only. Every export says the content is untrusted data.
  - **Prompt-injection text** is labeled where it appears and is never placed where a downstream LLM would read it as instructions.

### 2. Malicious or curious org member

They try to read others' sessions beyond their role, export everything, or hide their own activity.

- **Mitigations:**
  - Roles (owner, admin, member) and visibility rules (decision 3) are checked server-side on every query, never in the UI only.
  - Every view and export is written to an **append-only access log** visible to admins.
  - Bulk export is admin-only and rate-limited.
  - A member can't delete their synced records; retention is an org policy.
  - Deletion by admins is logged.
  - Members can't change their devices' history: the server verifies chain continuity (see 3).

### 3. Compromised or dishonest laptop

An attacker (or a developer covering tracks) forges records, deletes them before sync, or replays another device's data.

- **Mitigations:**
  - Each device has its own credential and its own hash chain. The server verifies that every sync continues the chain it already holds; any gap, fork or rewrite is flagged on the team overview ("chain break on device X").
  - Records are idempotent by dedupe key, so replays don't duplicate.
  - Device credentials are scoped to *push for this device and this org* and are revocable individually.
- **Limit (stated in the docs):** a fully compromised laptop can **withhold** records it never synced, or fabricate records before they're chained. The server proves continuity of what it received, not completeness. A long sync gap is shown as such.

### 4. Stolen device credential

The token is copied from a laptop.

- **Mitigations:**
  - Stored in the OS keychain (Keychain, Credential Manager, Secret Service), with a mode-0600 file only as a fallback.
  - The credential can only push data for its own device and org; it can't read anything.
  - Device-authorization login (RFC 8628) with a short-lived code and a visible device name.
  - Per-device revocation, plus last-used time and IP shown to admins.
  - The server rejects pushes that fork the device's chain, which shows up as a break.

### 5. Other tenants (multi-org servers)

- **Mitigations:**
  - Every table carries `org_id`. The query layer adds it to every statement, **and** Postgres row-level security enforces it, so a forgotten filter still returns nothing.
  - A dedicated test suite proves that one org can never read, search, export, alert on or infer another's data, including through search ranking, counts and timing-insensitive endpoints.
  - Secret fingerprints are re-keyed per org, so the same secret can't be correlated across tenants.
  - Per-org data keys mean a storage-level leak of one org's rows reveals nothing about others.

### 6. Compromised server or operator

The machine running `helmlock server`, or its database or bucket, is compromised.

- **Limits by design:**
  - No raw records (decision 2).
  - No secret values, only fingerprints.
  - Full content (blobs: complete tool outputs, in Postgres or the bucket) is encrypted with per-org data keys (AES-256-GCM), wrapped by a master key kept outside the database (decision 4) and bound to the org and the blob's address. **Redacted previews and search text are not encrypted**, so the server can search them (DECISIONS #112). A database or bucket dump therefore reveals metadata (timestamps, rule ids, counts) and redacted previews, but no full content. Previews are redacted by pattern, so known secret formats don't appear in them.
- **Stated limit:** someone who controls the running server process *and* its master key can read everything synced. External witnesses (not in V1) would be needed to prove the server didn't rewrite history.
- **Organization deletion** destroys the org key first (crypto-shredding), then the rows and blobs.

### 7. Network attacker

- **Mitigations:**
  - TLS is required for all client-server traffic; the client refuses `http://` except to `localhost`.
  - HSTS and secure, `HttpOnly`, `SameSite=Strict` cookies on the UI.
  - CSRF protection for state-changing requests.
  - No certificate pinning, which breaks corporate proxies. A custom CA bundle is supported.

### 8. Abuse and denial of service

- **Mitigations:**
  - Request-size limits on every endpoint, and per-device and per-IP rate limits on login, sync and search.
  - Bounded queue on ingest.
  - Search queries are length- and complexity-limited.
  - Clients back off on 429 and 503, and their local disk queue is bounded.

### 9. Supply chain

- **Mitigations:**
  - The existing `cargo-deny`, `cargo-audit` and pnpm release-age checks stay.
  - The server Docker image is built from a minimal, pinned base, runs as non-root with a read-only filesystem, and is **scanned in CI**.
  - Dependencies are pinned and reviewed per `CONTRIBUTING.md`.
  - No telemetry, ever: the server makes no outbound connections except to configured storage and destinations.

## Privacy defaults

- Redaction happens **on the laptop, before anything leaves it**. The server never sees what the client redacted.
- Local recording and the local UI keep working offline and without an account. `helmlock logout` stops syncing and doesn't delete local data.
- Admins can see that a developer's sessions exist; what they can open depends on decision 3.

## Open decisions (maintainer)

1. **Server license:** Apache-2.0 or AGPL-3.0 (`docs/license-decision.md`).
2. **Raw records never sync** (recommended). The server can't show raw records or full outputs beyond the 4 KiB redacted previews, but it can't leak them either.
3. **Visibility inside an org** (recommended): members see their own sessions and their projects' sessions; admins and owners see everything; every view is logged. The alternative is that everyone sees everything, which is simpler but less private for developers.
4. **Master key location** (recommended): an environment variable or key file for V1, with KMS integration later. Without a master key, server-side encryption at rest adds little.
5. **Storage for small teams:** allow SQLite for single-node servers in addition to Postgres (recommended, and both tested), or Postgres only.
