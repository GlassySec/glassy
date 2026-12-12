# SIEM export

helmlock can send its security events (findings, decisions, approvals and integrity events) to your SIEM or log pipeline. Delivery is durable and at least once, and it never slows an agent down: the hook doesn't know sinks exist.

**Status (Phase C, C7):**
- **C7a (done):** the framework, OCSF (file and HTTP), an S3-compatible archive, OTLP logs, and webhooks.
- **C7b (done):** Splunk HEC, Microsoft Sentinel, Elastic, Datadog, syslog and CEF.
- **C7c (done):** the detection pack in [`content/`](../content/README.md): Sigma rules with fixtures checked in CI, pySigma pipelines for Splunk, Sentinel and Elastic, a Splunk dashboard and Sentinel hunting queries.

## Configure

Create `sinks.toml` in helmlock's data directory, with one `[[sink]]` per destination. Secrets are never written in the file, only the names of the environment variables that hold them.

```toml
[[sink]]
id = "ocsf-file"
kind = "ocsf_file"
path = "/var/log/helmlock/events.ndjson"   # rotated at 50 MB

[[sink]]
id = "collector"
kind = "ocsf_http"
url = "https://collector.example.com/ingest"
token_env = "HELMLOCK_COLLECTOR_TOKEN"     # sent as a bearer token
ocsf_version = "1.10"                      # or "1.8"
events = ["finding", "decision", "approval", "integrity"]   # the default
min_severity = "low"

[[sink]]
id = "archive"
kind = "s3"
endpoint = "https://s3.us-east-1.amazonaws.com"
bucket = "acme-security-archive"
region = "us-east-1"
prefix = "agents/"
access_key_env = "HELMLOCK_S3_KEY"
secret_key_env = "HELMLOCK_S3_SECRET"
format = "ocsf"                            # or "canonical"

[[sink]]
id = "otel"
kind = "otlp"
url = "https://otel.example.com/v1/logs"

[[sink]]
id = "hook"
kind = "webhook"
url = "https://hooks.example.com/helmlock"
secret_env = "HELMLOCK_WEBHOOK_SECRET"     # Standard Webhooks signing
```

| Setting | Meaning |
|---|---|
| `events` | Any of `finding`, `decision`, `approval`, `integrity`, and `action`. `action` is every tool call, so it's opt-in. |
| `min_severity` | `info`, `low` (default), `medium`, `high` or `critical`. |
| `allow_private` | Allow `http://` and private or local addresses, for a collector on your own network. Off by default: URLs must be public `https://`. |
| `max_backlog`, `max_age_days` | The backlog bound (default 100,000 events and 7 days per event type). |

Then:

```bash
helmlock sinks test collector   # send one synthetic event; prints what the destination answered
helmlock sinks list             # delivery state per sink
helmlock sinks flush            # deliver everything pending now (no need if `helmlock up` runs)
```

`helmlock up` delivers every few seconds, in its own thread.

## Event types

| Type | When | Volume |
|---|---|---|
| `finding` | A rule matched (any decision, any phase). | medium |
| `decision` | The hook decided above `observe`, including blocked and asked actions. `enforced: false` marks "detected, not prevented" (post-tool rules) and paused enforcement. | low |
| `approval` | An approval step: `requested`, `answered`, `used`, `timed_out`, `refused`. | low |
| `integrity` | Hook removed or restored, enforcement gap, session context reset, policy fallback, pause and resume, sink backlog dropped. | rare |
| `action` | Every tool call (opt-in). | high |

Every encoder starts from one **canonical security event**, published as a JSON Schema ([`crates/core/schemas/security-event.v1.json`](../crates/core/schemas/security-event.v1.json)). Its fields:
- `id`, the idempotency key, and `type`, `time`, `severity`;
- `agent`, `session_id`, `project`, and the OpenTelemetry-compatible `trace_id` and `span_id`;
- the `rules` (id, title, control tags), and the `decision`, `phase` and `enforced`;
- the `action` (kind, tool, redacted summary) and the one-sentence `why`;
- the `approval` (step, verdict, scope, channel, time to answer, suspicious) or the `integrity_kind`.

## Formats

| Kind | Sends |
|---|---|
| `ocsf_file`, `ocsf_http` | **OCSF 1.10** (default) or **1.8**, one event per line (NDJSON). <br>• Decisions, approvals and actions are the action's own activity class: Process Activity 1007 (shell), File System Activity 1001, HTTP Activity 4002 (web fetches) or API Activity 6003 (MCP and other tools). They carry the `security_control` and `ai_operation` profiles, `action_id`, and `disposition_id`: Blocked 2, Delayed 14 (asked), Approved 8, Rejected 25, Detected 15 (not enforced), Allowed 1. <br>• Findings and integrity events are Detection Findings (2004). <br>• The canonical event rides along in `unmapped.helmlock`. |
| `s3` | Time-partitioned objects: `helmlock/<type>/dt=YYYY-MM-DD/hour=HH/<first id>-<count>.ndjson.zst`, OCSF or canonical, zstd-compressed (see the decision below). Not Amazon Security Lake, which needs Parquet and OCSF ≤ 1.3. |
| `otlp` | OTLP/HTTP JSON logs: the event name in `eventName` (`helmlock.decision`, …), trace and span ids, `security_rule.uuid` and `security_rule.name`, and `helmlock.*` attributes. |
| `webhook` | One POST per event, `{type, timestamp, data}`, with **Standard Webhooks** headers: `webhook-id` (the event id), `webhook-timestamp`, and `webhook-signature` (`v1,` plus base64 HMAC-SHA256 over `id.timestamp.body`; a `whsec_` secret is base64-decoded first, as the spec says). |

## SIEM destinations (C7b)

```toml
[[sink]]
id = "splunk"
kind = "splunk_hec"
url = "https://http-inputs-acme.splunkcloud.com:443/services/collector/event"
token_env = "HELMLOCK_SPLUNK_TOKEN"     # sent as "Authorization: Splunk <token>"
index = "security"                      # optional

[[sink]]
id = "elastic"
kind = "elastic"
url = "https://acme.es.example.com"     # helmlock POSTs to <url>/_bulk
token_env = "HELMLOCK_ELASTIC_API_KEY"  # sent as "Authorization: ApiKey <key>"
namespace = "default"

[[sink]]
id = "datadog"
kind = "datadog"
url = "https://http-intake.logs.datadoghq.com/api/v2/logs"   # your site's intake
token_env = "DD_API_KEY"
service = "helmlock"

[[sink]]
id = "sentinel"
kind = "sentinel"
url = "https://helmlock-dcr-abcd.eastus-1.ingest.monitor.azure.com"   # the DCR's logs ingestion endpoint
dcr_id = "dcr-0123456789abcdef0123456789abcdef"                       # its immutable id
stream = "Custom-HelmlockEvents"
tenant_id = "<your tenant id>"
client_id = "<app registration id>"
client_secret_env = "HELMLOCK_SENTINEL_SECRET"

[[sink]]
id = "syslog"
kind = "syslog"
url = "tls://siem.example.com:6514"     # tcp:// and udp:// only if you choose them
syslog_format = "cef"                   # or "json" (default)
ca_file = "/etc/ssl/acme-ca.pem"        # optional: a private CA
```

| Destination | What arrives |
|---|---|
| **Splunk HEC** | One event per finding or decision. <br>• Sourcetypes: `helmlock:agent:action`, `helmlock:agent:finding` and `helmlock:agent:audit` (decisions, approvals and integrity events). <br>• The canonical event plus CIM-style `action` (blocked, delayed, detected, allowed), `signature` and `signature_id`, and `vendor_product`. Deduplicate on `id`. |
| **Elastic** | `_bulk` `create` into `logs-helmlock.{action,finding,audit}-<namespace>`, with `_id` set to the event id, so a re-sent event is a 409 that counts as delivered. <br>• ECS: `@timestamp`, `event.*` (findings and integrity events are `event.kind: alert`), `rule.*`, `process.command_line`, `file.path` or `url.full`, `trace.id`. <br>• The canonical event under `helmlock`. <br>• Per-item errors: a refused item is quarantined, and a 429 or 5xx is retried. |
| **Datadog** | Logs intake v2 with `ddsource: helmlock`, `service`, `ddtags` (type, severity, agent, decision), and `status` from the severity. Datadog rejects logs older than 18 hours, so older events are sent with the current time and their real time in `original_time`. |
| **Microsoft Sentinel** | The Logs Ingestion API, authenticated with Entra ID client credentials (the token is cached and refreshed). <br>• Records use ASIM fields: `EventSchema` is `AgentEvent` (actions), `AlertEvent` (findings) or `AuditEvent` (decisions, approvals, integrity), plus `EventResult`, `EventSeverity`, `EventOriginalUid`, `EventProduct`, `RuleName`, `ActingAppName`, and the canonical event in `AdditionalFields`. <br>• [`content/sentinel/helmlock-dcr.json`](../content/sentinel/helmlock-dcr.json) creates the `Helmlock_CL` table and a `kind: Direct` DCR (no DCE needed). Give the app registration **Monitoring Metrics Publisher** on the DCR. |
| **syslog** | RFC 5424 with the registered `origin` and `meta` elements, and the canonical JSON or **`CEF:0`** as the message. <br>• Sent over **TLS (6514)** by default, with octet counting. Plain TCP and UDP only by explicit choice: UDP is lossy and spoofable. <br>• CEF puts the command in `cs1` (label `command`), the session in `cs2`, and escapes header and extension values per the spec. <br>• `HOSTNAME` is `-` unless you set `hostname`. |

**Each was tested against a mock receiver in CI.** One manual run against each real service is a maintainer step (`docs/MAINTAINER_TODO.md`).

## Detection content (C7c)

[`content/`](../content/README.md) holds Sigma rules for helmlock's events. It's versioned on its own and licensed Apache-2.0. The rules cover:
- a secret sent somewhere unexpected after possible prompt injection, and a secret seen then sent;
- self-protection triggered, hooks removed, enforcement gaps, and session history reset;
- repeated blocks in one session, a correlation that spots an agent probing the policy;
- first contact with a domain right after a secret read, another correlation;
- approvals answered suspiciously fast.

Every rule has positive and negative fixtures, checked in every CI run. To convert the rules to Splunk searches, Sentinel KQL and Elastic rules, run the "Content" workflow by hand (it uses pySigma).

## Delivery

- **At least once.**
  - Each sink keeps a cursor per event type, and advances it only after the destination accepted the batch.
  - A retry can repeat events, so deduplicate on `id`.
  - Batches are at most 1 MB.
- **Errors:**
  - **Temporary** (network, 429, 5xx): exponential backoff with jitter, up to 10 minutes. `Retry-After` is honored.
  - **Configuration** (401, 403, 404, missing credentials): the sink **pauses**, and `helmlock doctor` and `sinks list` say why. It resumes as soon as its settings in `sinks.toml` change.
  - **Refused payload** (400, 413, 422): the batch is split until the bad event is found. That event is **quarantined** in `sinks/<id>.quarantine.ndjson` and delivery goes on.
- **Bounded backlog:** past `max_backlog` events or `max_age_days`, the oldest are dropped, and an `integrity` event (`sink_backlog_dropped`) records how many.
- **Never on the hook path:** the hook doesn't read `sinks.toml`, and a test runs the hook with a dead sink configured. The dispatcher runs in its own thread in `helmlock up`.

## What leaves (and what doesn't)

- **Only redacted previews and helmlock's own facts:** rule texts, decisions, and the one-sentence why.
- **Never** tool output, prompts, raw records, secret values or secret fingerprints.
- **Self-protection** keeps agents from editing `sinks.toml` or the sinks' state, so an agent can't redirect or silence the export.

## Not yet

- **The team server sends nothing yet.** In team mode, the plan is for the server to send for every laptop, so credentials stay in one place. That needs decisions, approvals and integrity events synced to the server, which is milestone C8a. Until then, each laptop sends its own.
- **Deep links** to the replay need the team server's public URL (C8).
