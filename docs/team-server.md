# Team server

`helmlock server` runs helmlock for a team: one place where an organization's owners and admins can review every developer's agent activity, and members can review their own and their projects'. It's the same binary and the same read API as the local app. The local app is unchanged and never needs an account.

**Status: feature-complete for V1, not yet released** ([what was verified](v1-dod.md)).

- **Accounts and access:** accounts, organizations, roles and projects; per-user visibility enforced by Postgres; an append-only access log.
- **Data protection:** encryption at rest of full content, and retention.
- **Laptops:** `helmlock login` (browser approval), sync of redacted activity, and per-device tamper checks.
- **On the server:** the team UI with developer and project filters; Slack, webhook and OTLP alerts and exports; a Docker image and compose file.

Open the server in a browser to sign in. Every page (overview, sessions, risks, search, files, tools) shows the selected organization, scoped to what you may see.

## Run it with Docker (quickest)

```bash
cp .env.example .env        # fill in POSTGRES_PASSWORD and HELMLOCK_MASTER_KEY (commands in the file)
docker compose up -d --build
docker compose exec helmlock helmlock server add-org acme --name "Acme"
echo 'a long password here' | docker compose exec -T helmlock helmlock server add-user --email you@example.com --name "You"
docker compose exec helmlock helmlock server add-member --org acme --email you@example.com --role owner
```

Then, on each laptop: `helmlock login http://localhost:8080` (or your https URL).

- **The image:** distroless and non-root (no shell or package manager), read-only, with every capability dropped. It listens on 127.0.0.1:8080 of the host only.
- **Real teams:** put a TLS-terminating proxy in front, and set `HELMLOCK_PUBLIC_URL` to its https URL.
- **The master key** comes from `HELMLOCK_MASTER_KEY` in `.env`. Back it up, and keep `.env` out of git (it's ignored).
- **CI** builds this image, runs the whole flow (two laptops log in and sync, and each user sees only what they should), and scans the image for vulnerabilities.

## Run it

You need PostgreSQL 14 or later (17 is tested). The database user must be able to create schemas, roles and the `pg_trgm` extension.

```bash
export HELMLOCK_DATABASE_URL='host=localhost user=helmlock dbname=helmlock'   # libpq format; never a flag
helmlock server init-key /etc/helmlock/master.key                    # once; back it up, keep it out of the database
export HELMLOCK_MASTER_KEY_FILE=/etc/helmlock/master.key

helmlock server add-org acme --name "Acme"
helmlock server add-user --email dev@example.com --name "Dev"     # reads the password from stdin
helmlock server add-member --org acme --email dev@example.com --role admin
helmlock server run --listen 127.0.0.1:8080 --public-url https://helmlock.example.com
```

- **TLS:** put a TLS-terminating reverse proxy (Caddy, nginx, a cloud load balancer) in front, and pass its URL as `--public-url`. The server listens on plain HTTP and refuses state-changing requests from any other origin.
- **Projects:** `add-project --org acme --id web --name Web --git-repo github.com/acme/web`, then `add-project-member`, lets a member see everyone's sessions in that repository.
- **Access log:** `helmlock server access-log --org acme`, or `GET /api/v1/access-log` as an owner or admin.

## Who sees what

| Role | Sees |
|---|---|
| owner, admin | Every session in the organization, and the access log. |
| member | Their own sessions, plus every session of projects they belong to. |

- **Postgres enforces it.** Each organization has its own schema and its own database role. A request's reader switches to that role, which can read only that schema, can't write, and is subject to row-level-security policies (`crates/store/migrations-pg/0002_visibility.sql`). Sessions are filtered by owner and project, and events, findings, file touches, usage, secret sightings and quarantine follow their session. Anything outside a user's view looks like it doesn't exist (404).
- **Org-wide data** that every member can see: the tool and MCP inventory, and the ledger verification verdict.
- **The access log** records every API read (`view`) and export (`export`) with the user, time and path. It is append-only: the database refuses updates and deletes, and entries outlive a deleted organization.

## Sign-in

- **Passwords:** hashed with argon2id, 12 to 1024 characters.
- **Cookie:** sign-in sets an `HttpOnly; SameSite=Strict` cookie (`Secure` with an `https` public URL) that lasts 12 hours. Only a SHA-256 of its token is stored. Signing out deletes it, and disabling a user ends all of their sign-ins.
- **Throttling:** five failed sign-ins for an email within 15 minutes block further attempts for that email.
- **Unknown emails** take as long to reject as wrong passwords.
- **SSO:** sign-in goes through an `Auth` trait, so SSO can be added later (not in V1).

See `docs/threat-model.md` for the full analysis and `docs/storage.md` for the storage design.

## Encryption at rest

- **Keys:** `helmlock server init-key <path>` creates the master key file (mode 600; the server refuses a file other users can read). Every organization gets its own random AES-256-GCM key, stored only wrapped by the master key.
- **What's encrypted:** full content (blobs: complete tool outputs), in Postgres and in S3-compatible storage. Each ciphertext is bound to its organization and the content's hash, so it can't be moved to another org or address.
- **What isn't:** redacted previews and search text. They stay readable so the server can search them. Redaction is pattern-based: known secret formats are removed on the laptop and only keyed fingerprints are kept, but a secret in an unrecognized format could appear in a preview.
- **Deleting an organization** destroys its key first, so leftover copies (backups, a bucket) can't be decrypted.
- **Back up the master key.** Without it, stored content can't be read. Anyone holding both the key file and the database can read everything, so store them apart.

## Retention

`helmlock server set-retention --org acme --days 90` keeps an organization's sessions for 90 days (`--days 0` keeps them forever, the default). The server applies every policy at start and then hourly; `helmlock server apply-retention` runs it immediately.

- **What's deleted:** sessions that ended before the cutoff, with their events, findings, file touches, usage, secret sightings and quarantined records, then any content blob nothing references any more.
- **What's kept:**
  - The ledger, which holds only hashes and ids, so `verify` still checks the whole chain. It reports deleted blobs as removed by policy (`blobs_pruned`), not as tampering.
  - The access log.
- **Not yet:** deleting objects from S3-compatible storage (they stay encrypted with the organization's key, and deleting the organization makes them unreadable).

## Connecting a laptop: `helmlock login`

```bash
helmlock login https://helmlock.example.com     # prints a link and a code like BCDF-GHJK
helmlock logout                                  # revokes this computer and forgets the token
```

This is the OAuth 2.0 device authorization flow (RFC 8628), the one the GitHub CLI uses:

1. **Approve in the browser:** `login` prints a link to `<server>/device` and a short code. Open it, sign in, check that the code and computer name match your terminal, and approve the computer for an organization. Codes expire after 10 minutes and work once.
2. **The token:** the laptop then receives a device token (`gbxd_…`) and keeps it in `team.json` in its data directory, readable only by you.
   - The server stores only a hash of it.
   - The token stops working when it's revoked, when the user is disabled, or when they leave the organization.
   - Users list and revoke their devices with `GET /api/v1/devices` and `POST /api/v1/devices/{id}/revoke` (a UI comes with B5).
3. **What the approver sees:** the computer's name defaults to `helmlock on <os>`, so your hostname isn't revealed (use `--name` to set one).
4. **URLs:** the server must be `https://`; `http://` is accepted only for `localhost`.

After logging in, `helmlock up` syncs in the background (see below).

## Sync

After `helmlock login`, `helmlock up` uploads new activity every 30 seconds, backing off after failures (it says so when it starts). `helmlock sync` uploads immediately.

- **What leaves the laptop:**
  - sessions, events with their **redacted** previews, findings, file touches, token usage, secret **fingerprints** (never values), and the tool and MCP inventory;
  - **full tool outputs, redacted on the laptop first**, re-addressed by the hash of the redacted text, and encrypted by the server with the organization's key. Binary outputs and outputs over 4 MB keep only their preview.
- **What never leaves:** raw transcript records, and anything outside the database (your files, the signing key, the hook spool).
- **Ownership:** the server attributes every uploaded session to the account that approved the device. A laptop can't choose the owner, and rows aimed at someone else's sessions are refused.
- **Delivery:**
  - Sync reads straight from the local database from a saved position (`sync.json`), so being offline loses nothing; the next run continues.
  - Uploads are idempotent, so a resend after a network error is harmless.
  - Only the request's validation errors are reported to the laptop; anything else is retried.
- **Stopping:** `helmlock logout` stops syncing, revokes the device and forgets the sync position.
- **Tamper evidence per device:**
  - Each laptop also syncs its ledger: hashes and ids only, plus each record's origin, a source path relative to the agent's folder.
  - The server checks every record as it arrives (its hash, and its link to that device's previous record). It records gaps, breaks, rewrites of records it already has, and forged hashes as problems, and keeps the first copy.
  - `/api/v1/verify` then reports the device chains: it rechecks every stored record, so later edits in the server's database are caught too. Owners and admins see every device's chain, members their own.
- **Anchoring and receipts (Phase C):** laptops also sync their decision, approval and integrity receipts (redacted summaries), their signed checkpoints and their checkpoint key. The server pins the key and verifies the checkpoints, so a chain cut back after a sync is reported (`truncated`). See [team-policy.md](team-policy.md), which also covers the organization's signed policy and exemptions.
- **Not yet:** deleting server data when it's deleted on the laptop (server retention does that).

## The team UI

Open the server's URL in a browser. It's the same app as the local UI, in team mode:

- **Getting in:** sign in with your email and password, and pick an organization if you belong to several (switch anytime in the header).
- **The pages** (overview, sessions, risks, search, files, tools, causal chains) show the selected organization, scoped by Postgres to what you may see.
- **Computers** lists the computers you connected with `helmlock login`, and revokes them.
- **Access log** (owners and admins) shows who viewed or exported what.
- **`/device`** approves a new computer (`helmlock login` prints the link).

- **Sessions** shows who each session belongs to, with filters by developer and by team project (`add-project`).

## Alerts and exports

```bash
helmlock server add-destination --org acme --kind slack            # paste the Slack incoming-webhook URL when asked
helmlock server add-destination --org acme --kind webhook --min-severity critical
helmlock server add-destination --org acme --kind otlp --url https://collector.example.com/v1/logs
helmlock server list-destinations --org acme
helmlock server remove-destination --org acme --id dst_…
```

- **When:** new findings are sent as laptops sync. A resent batch alerts no one twice.
- **Alerts (`slack`, `webhook`):** findings at or above `--min-severity` (default high), plus every secret exposure and every high-confidence prompt injection.
  - **Slack:** messages are escaped, so text from agent activity can't ping `@channel` or disguise a link.
  - **Webhooks:** each one is JSON signed with `X-Helmlock-Signature: sha256=HMAC(secret, "<X-Helmlock-Timestamp>.<body>")`. The secret is printed once when you add it.
- **Exports (`otlp`):** every new finding as an OTLP/HTTP JSON log record, with the agent's `traceId`/`spanId`, the rule, severity and control tags, so findings line up with your existing traces.
- **Never sent:** tool output, secret values or raw records; only rule, severity, title, the redacted explanation, ids and a link.
- **Safety:** destination URLs (which often contain tokens) are stored encrypted with the organization's key. They must be public `https://` hosts, and redirects are never followed. `server run --allow-private-destinations` permits private or loopback addresses and plain http, for an internal collector.
- **Delivery:** in the background, three attempts each; failures are logged without the URL.
