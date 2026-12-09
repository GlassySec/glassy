# Evidence bundle format (version 1)

An evidence bundle is one JSON file that proves what glassbox recorded for a session or a time range. Anyone can check it offline, without glassbox, using SHA-256, Ed25519 and canonical JSON. This page is the specification, so a third verifier can be written from it.

```bash
glassbox evidence export --session <id> -o evidence.json   # or --days 7
glassbox evidence verify evidence.json
glassbox-verify evidence.json                               # the standalone verifier (crates/verify)
```

Or open `crates/verify/verify.html` in a browser and choose the file. The check runs in the page with WebCrypto, and nothing is uploaded.

## Structure

```json
{
  "manifest":    { ... },
  "signature":   { "key_id": "…", "ed25519": "…" },
  "ledger":      [ { "seq": 1, "record": "<canonical JSON>", "prev_hash": "…", "hash": "…" }, ... ],
  "checkpoints": [ { "v": 1, "chain_id": "…", "seq": 5, "head_hash": "…", "count": 5, "time": 0, "key_id": "…", "sig": "…", "witnesses": [] } ],
  "receipts":    [ "<raw spool line>", ... ],
  "policies":    [ { "fingerprint": "…" } ],
  "events":      [ { "id": "…", "session_id": "…", "ts": 0, "kind": "…", ... } ],
  "public_keys": { "device": "<hex Ed25519 public key>" }
}
```

**`manifest`:**

| Field | Meaning |
|---|---|
| `format` | `"glassbox-evidence"` |
| `version` | `1` |
| `created` | When the bundle was made (ms since the epoch, UTC). |
| `scope` | `{"session": "<id>"}` or `{"from": ms, "to": ms}`. |
| `product_version` | The glassbox version that made it. |
| `device_key` | The device's Ed25519 public key, hex (64 characters). |
| `chain` | `{first_seq, last_seq, first_prev_hash}`: the run of ledger records included. |
| `sessions` | Session ids in those records. |
| `counts` | `{records, checkpoints, receipts, events}`. |
| `sections` | SHA-256 (hex) of the canonical JSON of each section: `ledger`, `checkpoints`, `receipts`, `policies`, `events`. |

**Canonical JSON** is RFC 8785 (JCS): object keys sorted by UTF-16 code units, no whitespace, ES6 number and string serialization. Every number in a bundle is an integer within ±2⁵³.

**Key ids** are the first 16 hex digits of SHA-256 of the 32-byte public key.

## Verification

A bundle is valid only if every step passes:

1. **Manifest:** `format` and `version` are as above. `signature.key_id` is the id of `device_key`, and `signature.ed25519` is a valid Ed25519 signature by `device_key` over the canonical JSON of `manifest`.
2. **Sections:** for each section, SHA-256 of its canonical JSON equals `manifest.sections[name]`.
3. **Ledger:** records are consecutive from `chain.first_seq` to `chain.last_seq`. For each row:
   - `prev_hash` equals the previous row's `hash` (the first row's equals `chain.first_prev_hash`);
   - `record` is canonical JSON whose `seq` equals the row's;
   - `hash` = SHA-256 of the UTF-8 bytes of `record` followed by `prev_hash` (as lowercase hex text).
4. **Checkpoints:** each checkpoint's `key_id` is the device key's id. Its `sig` is a valid Ed25519 signature over the canonical JSON of `{v, chain_id, seq, head_hash, count, time, key_id}`. A checkpoint whose `seq` falls in the run has `head_hash` equal to that record's hash, and **at least one checkpoint is at `chain.last_seq`**: the run ends at a signed head, so it can't have been truncated.
5. **Receipts:** SHA-256 of each receipt string's UTF-8 bytes equals the `raw` field of some record in the run. A receipt with a `sig` object (`ask`, `block` and approval steps) carries a valid Ed25519 signature by the device key over the canonical JSON of the receipt without its `sig` and `v` fields.
6. **Events:** each event's `id` appears in some record's `events` list. Events are redacted previews, included for context: what's proven is that they came from records in the chain, not their text.

## What a valid bundle shows, and what it doesn't

**It shows:**
- Nothing in the run of records was edited, removed, reordered or cut off after the device signed its checkpoints.
- The receipts (decisions, approvals, integrity events) are records of that run.
- Signed receipts are attributable to the device key.

**It doesn't show:**
- **That the device key belongs to whom you think.** Compare its key id out of band, or with the key a team server pinned for the device when it first synced (`device_keys`, `docs/team-policy.md`).
- **That the owner of the machine didn't rewrite and re-sign everything before exporting.** A key kept on the same machine can't prevent that (see the threat model). External witnesses are a later feature.
- **The policy text behind a fingerprint.** Only fingerprints are included, since older policy texts aren't kept.

## Scope details

- A bundle's run starts at the first record in scope and ends at the **first checkpoint at or after** the last record in scope. Export signs a checkpoint at the head first, so a fresh export always ends at a checkpoint.
- The run can include records of other sessions recorded in between, because the chain must be contiguous. Those appear as ledger records: hashes, origins and session ids, not content.
