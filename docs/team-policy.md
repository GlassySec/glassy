# Team policy, exemptions and checkpoint anchoring

With a team server (`docs/team-server.md`), an organization can publish a **policy floor**: rules its members' computers enforce at least as strictly as it says, whatever their own `rules.toml` says. Developers ask for time-limited **exemptions**, which admins grant or deny. The server also **anchors** each computer's tamper-evident ledger, so a chain cut back after a sync is detected.

## Publishing a policy (admins)

The policy is a `rules.toml` file (the same format as `docs/enforcement.md`): a `[decisions]` table, an optional `preset`, extra `[[rule]]`s, and `[fail]`.

```bash
helmlock server policy push --org acme policy.toml        # publish a new version
helmlock server policy push --org acme policy.toml --no-pause   # and forbid `helmlock pause`
helmlock server policy show --org acme                    # the current version, exemptions, text
helmlock server policy key  --org acme                    # the key laptops pin, and its fingerprint
```

- **Each version is signed** with the organization's own Ed25519 policy key. The key is created on first use and stored sealed with the organization's data key, which the master key wraps.
- **A policy that doesn't load is refused**, for example one that names an unknown rule.
- **Versions only go up.** Unexpired exemptions carry over to each new version.

## On each computer

- **`helmlock login` pins the policy key** in `team.json` and prints its fingerprint. Compare it with `helmlock server policy key` on the server, out of band.
- **Every sync fetches the current policy** and checks it against the pinned key and the organization the computer logged in to. A good one is cached as `org-policy.json` in the data directory. An older version never replaces a newer one.
- **A policy that doesn't verify is never used.**
  - If the server sends one, sync fails and records an `org_policy_invalid` integrity event; the cached version stays in force.
  - If the cached file is edited on disk, the hook ignores it and records the same event; the next sync replaces it.
- **`helmlock logout` removes the cached policy.** Logging out is a choice a computer's owner can make. Managed installs (C8b) are how an organization keeps its policy on computers it administers.

### How the floor layers

The hook builds one rule set from the built-in rules, the organization's policy and the user's `rules.toml`:

| Setting | Outcome |
|---|---|
| A rule the org decides on (`[decisions]` or its preset) | The stricter of the org's decision and the user's. A user can raise `warn` to `block`, never lower `block` to `warn`. |
| A rule the org decides on or defines | Can't be disabled locally (`disable = [...]` is ignored for it). |
| A `[[rule]]` the org defines | Replaces a local or built-in rule with the same id. |
| `[fail]` in the org's policy | A floor per decision: closed beats open. An org `[fail]` section is complete, so fields it omits take the secure defaults (open for observe, warn and guide; closed for ask and block). |
| `--no-pause` | `helmlock pause` refuses, and an existing pause stops applying. |

- **Decisions record it.** Each decision receipt carries the org policy version in force (`policy.org_version`), and the matched rule's layer is `org` when the org set the decision.
- **`helmlock policy test` shows the organization's version** and layers the policy exactly as the hook does.

## Exemptions

A developer asks:

```bash
helmlock exempt request --rule secret-read.env-file --for 7d --reason "rotating fixtures this week"
helmlock exempt request --rule secret-read.env-file --scope all --for 8h --reason "…"
helmlock exempt list        # exemptions in force on this computer
```

- `--scope project` (the default) covers the current directory and everything under it; `--scope all` covers every project.
- An exemption lasts up to 90 days, needs a reason, and must name a rule of the organization's policy.

An admin decides:

```bash
helmlock server exemptions list  --org acme
helmlock server exemptions grant --org acme exm_…
helmlock server exemptions deny  --org acme exm_…
```

- **Granting publishes a new signed version** that carries the exemption. Members' computers get it at their next sync.
- **While an exemption is in force,** the rule's decision is `observe` for actions in its scope. It is still detected and recorded, and the matched rule's layer is `exemption <id>`, so every affected decision names the exemption.
- **Exemptions expire on their own**, on the computer's clock. New versions drop expired ones.
- **The server decides who asked:** a request carries the device's user, never a name from the request.

## What syncs, and anchoring

Besides sessions and findings, sync now sends:

- **Decision, approval and integrity receipts**, as the computer's tables hold them: rule ids, decisions, redacted summaries and receipt hashes. The full receipts stay chained in the local ledger.
- **Signed checkpoints** covering the records already sent, and the computer's checkpoint public key.

The server:

- **pins each device's checkpoint key** on first sight; a different key later is reported as `key_changed` and not accepted;
- **verifies each checkpoint's signature** (`bad_checkpoint` if it fails) and compares its head with the record it holds (`checkpoint_mismatch`);
- **keeps verified heads.** If a device later sends a rewritten record at or below a head it signed, that is `rewritten` and `truncated`: the chain was cut back and rewritten after the server anchored it.

These problems join the existing per-device chain problems (gaps, breaks, rewrites) in the team server's ledger verification.

**What anchoring doesn't cover:** records that never reached the server. A computer that is offline, or never syncs, can still rewrite its own unsynced tail before anyone sees it (`docs/threat-model.md`).

## API

The laptop endpoints are in `docs/api.md` → "Team policy".
