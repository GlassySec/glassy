# Local HTTP API (v1)

`glassbox up` serves the API and the embedded UI on `127.0.0.1` only (`--port`, default: any free port). Everything is read-only `GET`, except answering an approval (below).

## Authentication and request rules

1. On start, `glassbox` prints a sign-in link, `http://127.0.0.1:<port>/auth?t=<token>`. The token is 256 random bits, new on every launch.
2. `GET /auth?t=<token>` sets the cookie `glassbox_<port>` (a separate random value; `HttpOnly; SameSite=Strict; Path=/`) and redirects to `/`, which removes the token from the address bar. The link stays valid until the process exits.
3. Every other path needs that cookie. Without it, `/api/*` returns `401 {"error":"unauthorized"}` and pages return a short HTML explanation.
4. On every request, including `/auth`:
   - `Host` must be exactly `127.0.0.1:<port>` or `localhost:<port>`, otherwise `403`. This defeats DNS rebinding.
   - If `Origin` is present, it must be `http://127.0.0.1:<port>` or `http://localhost:<port>`. `Sec-Fetch-Site: cross-site` is refused. Both return `403`.
   - Methods other than `GET`/`HEAD` return `405`. The one exception is `POST /api/v1/approvals/{id}`, which also needs a present same-origin `Origin` and the per-launch CSRF token in `X-Glassbox-Csrf`; without them it's `405` too.
5. Every response carries `Content-Security-Policy: default-src 'self'; img-src 'self' data:; connect-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cross-Origin-{Opener,Resource}-Policy: same-origin`. API responses use `Cache-Control: no-store`.

All text in responses comes from **preview columns** (redacted, at most 4 KiB). It is untrusted data: clients must render it as text, never as HTML.

## Endpoints

| Endpoint | Returns |
|---|---|
| `GET /api/v1/meta` | `{name, version, api}` |
| `GET /api/v1/sessions?limit&offset` | `{sessions: [Session]}`, most recent first. `limit` defaults to 1000 (max 10000). |
| `GET /api/v1/sessions/{id}` | `Session`, or `404` |
| `GET /api/v1/sessions/{id}/events?limit&offset` | `{events: [Event], total, next_offset}` in display order `(ts, seq)`. `limit` defaults to 10000 (max 50000). `404` if the session doesn't exist. |

**Session:** `id, agent, project_path, git_branch, title, started_at, ended_at, models[], tokens{input, output, cache_read, cache_creation}, cost_usd, action_count, files_changed, event_count, risk_max, risk_counts`.

**Event:** `id, parent_id, agent_id, seq, ts, kind, tool_name, tool_use_id, prompt_id, text, input, input_truncated, output{preview, bytes, truncated, has_full}, exit_code, exit_code_origin, is_error, duration_ms, model, file{path, op, hunks[]}, sources[], risk_max, raw{origin, line}, risks[], trace_id, span_id, parent_span_id, surface, context`.
- `trace_id`, `span_id`, `parent_span_id`, `surface` and `context` are the event model v2 fields (`docs/event-schema.md`).
- `input` is parsed JSON when the preview is complete; when `input_truncated` is set, it's the cut preview as a string.
- `risks[]`: `{rule_id, severity, title, explanation, owasp_id, heuristic, controls[]}`, highest severity first. `explanation` ends with the matched evidence, which is redacted. `controls` lists the control references the finding is evidence for (`SOC2:CC8.1`, `OWASP-ASI:ASI02`; see `docs/controls.md`); `owasp_id` repeats the OWASP one. `heuristic: true` marks rules that can misfire.
- Session `risk_max` is the highest event severity, and `risk_counts` counts events per highest severity, e.g. `{"high": 2, "low": 5}`.
- A tool call and its `tool_result` share `tool_use_id`, and the result's `parent_id` is the call's `id`.
- Kinds and fields are described in `docs/event-schema.md`. Timestamps are ms since the epoch (UTC).

The UI is served from the same origin. Unknown extension-less paths return `index.html` (client-side routes). A build without `web/dist` serves a short "UI not built" page instead.

## Search, risks, files and live updates

| Endpoint | Returns |
|---|---|
| `GET /api/v1/search?q=&limit&offset` | `{hits: [Hit], more}`, newest first. `limit` defaults to 100 (max 1000). A malformed query gets `400 {"error": "<what to fix>"}`. |
| `GET /api/v1/risks?rule=&min=&control=&limit&offset` | `{items: [RiskItem]}`, newest first. `rule` is a rule-id prefix; `min` is a minimum severity (`info` … `critical`); `control` is a control reference (`SOC2:CC8.1`) or a whole framework (`SOC2`). |
| `GET /api/v1/controls` | `{disclaimer, frameworks: [{id, name, url, verified, controls: [{control, id, title, url, findings, events, rules[], max_severity, last_ts}]}], custom: [...]}`: the control catalog with finding counts. Custom framework references from user rules are listed under `custom`. |
| `GET /api/v1/overview?days=30` | The security overview (home screen) for the last `days` days (`0` = all time; default 30): `{since, sessions, sessions_with_findings, events, by_severity, risky, secrets, injection, new_domains[], new_mcp_servers[], ledger{records, checkpoints, last_checkpoint_at, uncovered}}`. `risky`/`secrets`/`injection` are `{count, sessions, latest: [RiskItem]}`; first-seen entries are `{kind, value, first_seen, event_id, session_id, session_title}`. |
| `GET /api/v1/verify` | Verifies the ledger now (the same checks as `glassbox verify`; read-only, can take a while on large histories): `{ok, records, blobs_checked, checkpoints, uncovered, last_checkpoint_at, problem}`. |
| `GET /api/v1/events/{id}/chain` | The causal chain of an event: `{session_id, event_id, note, steps: [{relation, why, event: Event}]}`, oldest first, ending with the event itself. `relation` is `prompt` (the turn's prompt), `context` (a tool result read earlier in the turn), `injection` (one flagged as possible prompt injection, in this or an earlier turn), `source` (the request that brought flagged content in), `reasoning`, `parent` (a result's call or a subagent's launch) or `target`. `404` if the event doesn't exist. |
| `GET /api/v1/inventory` | `{servers: [{agent, server, version, first_seen, last_seen, first_event_id}], tools: [{agent, server, name, uses, description, first_seen, last_seen, changed_at}], changes: [{ts, agent, server, tool, change, old_value, new_value, event_id, session_id}]}`. `server` is `""` for built-in tools. Descriptions are redacted and truncated; render them as text. See `docs/inventory.md`. |
| `GET /api/v1/risks/summary` | `{rules: [{rule_id, title, severity, count, last_ts, owasp_id, heuristic, controls[]}]}`, most severe and most frequent first. |
| `GET /api/v1/files?q=&sort=recent&limit&offset` | `{files: [{path, touches, edits, reads, sessions, last_ts, risk_max}]}`, most touched first (or most recent with `sort=recent`). `q` filters by path substring. `risk_max` is the most severe finding on any event that touched the file (`none` if there are none). |
| `GET /api/v1/files/touches?path=` | `{touches: [{event_id, session_id, session_title, ts, op}]}`, newest first. |
| `GET /api/v1/stream` | Server-Sent Events: `ready` on connect, then `change` whenever stored data changes (new events, tags or sessions). The data is an opaque change token. Refetch on `change`. |

**Hit:** `event_id, session_id, ts, kind, tool_name, risk_max, session_title, project_path, snippet[{text, hit}]`. `hit: true` marks matched text. Render segments as text; there is no markup anywhere.

**RiskItem:** `event_id, session_id, session_title, project_path, ts, kind, tool_name, summary` (a one-line redacted preview: the command for shell calls) and `risk` (a risk tag).

**Query language (`q`, and `glassbox search`):**
- Free-text terms of **3+ characters** match as substrings (trigram index), and all are required. `"quoted phrases"` keep spaces.
- Filters:
  - `tool:Bash`, `tool:mcp__*`: tool name, with `*` as a wildcard.
  - `kind:shell|edit|read|prompt|assistant|thinking|mcp|fetch|subagent|result|error|system`
  - `path:.env`: file paths, and shell commands containing the text.
  - `surface:operational|cognitive|contextual`: the AgentTrace surface (see `docs/event-schema.md`).
  - `control:SOC2:CC8.1` or `control:OWASP-ASI`: findings that are evidence for a control or framework.
  - `risk:any`, `risk:high` (that level or above), or `risk:secret-read` (a rule-id prefix).
  - `project:<substring>`, `session:<id prefix>`
  - `after:2026-01-31`, `before:2026-02-01T12:00:00Z` (UTC; `before` is exclusive).
- Anything else with a colon (for example a URL) is plain text.

To link to one event in the UI, use `/sessions/<session id>?event=<event id>`.

## Approvals (Phase C, C3)

| Endpoint | Returns |
|---|---|
| `GET /api/v1/approvals` | `{csrf, approvals: [{id, created, expires, agent, session, project, kind, tool, summary, why, rules[], code}]}`: requests waiting for an answer, newest first. `summary` is the redacted, truncated action: render it as text. `csrf` is the token for answering. `404` on the team server. |
| `POST /api/v1/approvals/{id}` | Body `{verdict: "approved"\|"denied", scope: "once"\|"session"\|"window", window_minutes?, automated}`. Header `X-Glassbox-Csrf: <csrf>` and a same-origin `Origin` are required. `automated: true` (the browser's `navigator.webdriver`) is refused with `403`. Returns `{id, verdict, scope, until, suspicious}`, or `409 {error}` if the request is unknown, expired or already answered. See `docs/approvals.md`. |

## Decisions and integrity events

What glassbox itself decided, from the receipts the importer stores. Local mode only for now: the team server returns empty lists.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/sessions/{id}/decisions` | `{decisions: [Decision], integrity: [Integrity]}` in time order. A `Decision` is `{id, event_id?, tool_use_id?, ts, phase: "pre"\|"post"\|"prompt", decision: "warn"\|"guide"\|"ask"\|"block"\|"observe", enforced, paused, summary, rules: [{id, decision}], message?, guidance?, fail_mode?, signed, approval?}`. `event_id` links it to the tool call once imported. `enforced: false` means "detected, not prevented" (after the action) or "would have…" (paused). `approval` is `{id, step, verdict?, scope?, channel?}` for an `ask`: the last step (`requested`, `answered`, `used`, `timed_out`, `refused`, …) and the answer, if any. `summary` is redacted: render it as text. `404` if the session doesn't exist. |
| `GET /api/v1/integrity?limit` | `[Integrity]`, newest first: `{id, ts, kind, agent?, session_id?, detail}`, such as a pause, a removed hook, a policy fallback or a reset session history. `limit` defaults to 20 (max 200). |

## Policy simulation (Phase C, C6)

| Endpoint | Returns |
|---|---|
| `GET /api/v1/simulate?rule=ID&decision=block&days=30` | What that rule would have done at that decision on the last `days` days (default 30) of recorded history: `{rule_id, decision, days, events, actions, sessions, projects, examples: [{session_id, event_id, ts, kind, summary}], snippet, command}`. `snippet` and `command` show how to apply it; the API never changes policy. `404` on the team server. |

## Export

`GET /api/v1/sessions/{id}/export?format=html|md|json` returns the session as a download (`Content-Disposition: attachment`). Exports from the API are always redacted.
- `json`: `{version, generator, exported_at, redacted, session, events}` (the same shapes as above).
- `md`: Markdown in which all transcript text is inside code fences or code spans.
- `html`: a single self-contained file with a hash-based CSP and no network access. A build without the web UI returns `503` and explains how to build it.

The CLI (`glassbox export`) can also write JSON with each event's unredacted `raw_record` (`--no-redact`).

## Team mode (`glassbox server`)

The team server (`docs/team-server.md`) serves the same read endpoints. Each request is scoped to the signed-in user's selected organization and role, and anything outside it returns `404`. The differences:

- **Sign-in:** `POST /api/v1/login` with `{"email", "password"}` sets the `glassbox_team` cookie (`HttpOnly; SameSite=Strict; Path=/`, plus `Secure` behind HTTPS) and returns `{user, orgs}`. With exactly one organization, it is selected. Wrong credentials return `401`, and repeated failures `429`.
- **Other endpoints:**

| Endpoint | Does |
|---|---|
| `POST /api/v1/logout` | Ends the sign-in (`204`). |
| `GET /api/v1/me` | `{user, orgs: [{org_id, org_name, role}], org}`. |
| `POST /api/v1/orgs/{org}/select` | Chooses the organization (`204`; `404` if not a member). Read endpoints return `409` until one is chosen. |
| `GET /api/v1/access-log` | Owners and admins: `{entries: [{ts, user_id, action, target}]}`, newest first. Members get `403`. |

- **Request rules:**
  - `POST`s must be `Content-Type: application/json` with an `Origin` equal to the server's public URL, otherwise `403`.
  - Any request with a different `Origin`, or with `Sec-Fetch-Site: cross-site`, gets `403`.
  - The security headers are the same as in local mode.
- **Logging:** every read and export is recorded in the organization's access log.

### Device login (`glassbox login`, RFC 8628)

Called by the laptop without a cookie (so no `Origin` is required, but a foreign `Origin` is still refused):

| Endpoint | Does |
|---|---|
| `POST /api/v1/device/code` `{name}` | Starts a login: `{device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval}`. Rate-limited server-wide (`429 slow_down`). |
| `POST /api/v1/device/token` `{device_code}` | `400 {"error": "authorization_pending" \| "access_denied" \| "expired_token"}` until approved, then once `{access_token, token_type: "Bearer", device_id, org}`. |
| `POST /api/v1/device/logout` (`Authorization: Bearer …`) | Revokes the calling device (`204`). |

Called by a signed-in browser (same-origin rules as above):

| Endpoint | Does |
|---|---|
| `GET /api/v1/device/pending?code=…` | `{device_name}` waiting under a code, or `404`. |
| `POST /api/v1/device/approve` `{user_code, approve}` | Approves or denies it for the selected organization (`204`, or `404` if unknown, expired or used). Logged in the access log. |
| `GET /api/v1/devices` | The user's devices: `{devices: [{id, org_id, name, created_at, last_seen_at, revoked_at}]}`. |
| `POST /api/v1/devices/{id}/revoke` | Revokes one of the user's own devices (`204`, otherwise `404`). |

### Sync (`glassbox sync`)

`POST /api/v1/sync` with `Authorization: Bearer <device token>` and a JSON batch `{tables: {<table>: [rows]}, blobs: {<sha256>: <redacted text>}}`, up to 48 MB.
- **Allowed:** tables and columns are fixed allowlists (`crates/store/src/sync.rs`). Raw-record columns are never accepted.
- **Ownership:** the device token decides the user and organization. Sessions are stamped with that user; rows for other users' sessions are refused and counted.
- **Blobs** must hash to their key, and are encrypted with the organization's key.
- **Answers:**
  - `200 {org, stats: {rows, blobs, refused}}`;
  - `400 {error}` for an invalid batch;
  - `401` if the token is revoked or the user lost access.
- **Receipts, checkpoints and the device key (C8a):** `receipts: [{kind, row}]` (`decisions`, `approvals` or `integrity_events`, allowlisted columns), `checkpoints: [<signed checkpoint JSON>]` and `public_key` (hex). The server pins the key, verifies checkpoints and records chain problems (`docs/team-policy.md`). `stats` adds `receipts` and `chain_problems`.
- **Idempotent:** resending a batch changes nothing.

### Team policy (Phase C, C8a)

Called by laptops with `Authorization: Bearer <device token>`:

| Endpoint | Does |
|---|---|
| `GET /api/v1/policy/key` | `{org, public_key, fingerprint}`: the key `glassbox login` pins. |
| `GET /api/v1/policy` | The newest signed policy document `{org, version, policy, exemptions, allow_pause, created_at, signature}`, or `204` if none is published. |
| `POST /api/v1/exemptions` `{rule, project?, until, reason}` | Requests an exemption for the device's user (`201 {id}`; `400 {error}` for an unknown rule, a missing reason, or more than 90 days). |

Admins publish versions and decide on requests with `glassbox server policy` and `glassbox server exemptions` (`docs/team-policy.md`).

### Team approvals (Phase C, C8b)

Called by laptops (`glassbox up`) with the device token:

| Endpoint | Does |
|---|---|
| `POST /api/v1/device/approvals` (a request as the hook wrote it, without its code and MAC) | Stores a team approval request for the device's user (`201`; idempotent per id; `400 {error}` if invalid or the device has 20 open). Posts to the organization's Slack destinations. |
| `GET /api/v1/device/approvals/{id}` | The signed answer `{org, device_id, id, action_key, session, verdict, scope, until, approver, answered_at, sig}` once there is one, else `204`. Only the requesting device can read it. |

Called by a signed-in browser (owners and admins of the selected organization; same-origin rules as above):

| Endpoint | Does |
|---|---|
| `GET /api/v1/team/approvals` | `{me, approvals: [{id, requester_id, requester, device_id, agent, session, project, kind, tool, summary, why, rules, created, expires, status}]}` for the last 24 hours, newest first. `status` is `pending`, `approved`, `denied` or `expired`. Members get `403`. |
| `POST /api/v1/team/approvals/{id}` `{verdict, scope, window_minutes?, automated}` | Answers (`200 {id, verdict, scope, until}`). `409 {error}` for your own request, a member, an expired or already answered request, or a window over 24 h. `403` if `automated` (`navigator.webdriver`). Logged in the access log. |
