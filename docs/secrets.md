# Secret exposure tracking

Agents read secrets all the time: `.env` files, cloud credentials, tokens in command output. Reading one is worth knowing about (the `secret-read.*` rules). What matters most is a secret that the agent **saw and then sent somewhere**. glassbox tracks that flow.

## How it works

1. **Seen.** At ingest, before anything is redacted, glassbox scans what the agent *saw* (prompts and the full content of tool results: files read, web pages, command output, MCP results) with the same patterns that drive redaction. Each secret found is recorded as a *sighting*.
2. **Sent.** It also scans what the agent *sent*:
   - shell commands that talk to the network (`curl`, `wget`, `nc`, `ssh`, `scp`, `git push`, `npm publish`, `Invoke-WebRequest`, …);
   - web fetches;
   - MCP tool calls;
   - content written into files.
3. **Exposure.** If a sent secret was seen earlier, in the same session or any earlier one, the event gets a finding:

| Rule | Severity | When |
|---|---|---|
| `secret-exposure.sent` | high | sent over the network or to an MCP server |
| `secret-exposure.written` | medium | written into a file (where it may be committed or shared) |
| `exfil.secret-after-injection` | critical | sent to a destination that isn't the secret's own service, after content that looked like a prompt injection ([provenance](provenance.md)) |

Each finding explains what kind of secret it was and where it was seen. The event's [causal chain](api.md) shows the exact event where the agent first saw it, even in another session. A secret that was never seen before isn't flagged by these rules.

## What is stored

- **Never the secret value.** A secret is identified by a fingerprint: `HMAC-SHA256(install key, value)`, truncated to 128 bits.
- The install key is 32 random bytes, created on first use and kept in the database. Fingerprints from different installs can't be compared, and guessing a value from its fingerprint requires the key.
- Each sighting row has the fingerprint, the secret's *kind* (e.g. `openai-key`), the event, and the direction (seen or sent) and channel.
- Previews, the search index, findings, sightings, API responses and exports never contain the value; a test checks all of these.
- As everywhere in glassbox, the **raw source record** (zstd, local only) still contains whatever the transcript contained. That is what makes replay and verification possible; see the README's privacy section.

## Limits

- **Only recognized formats are tracked:** API keys, tokens, private keys, passwords in URLs, `Authorization` headers and `.env`-style assignments (the redaction patterns in `crates/core/src/redact.rs`). Unusual formats aren't tracked.
- **Transformed secrets aren't followed:** a secret that is encoded, split or otherwise changed before it's sent produces a different fingerprint.
- **Only network-capable shell commands count as "sent".** A secret passed to a local program that then uploads it isn't seen.
- Secrets shorter than 8 characters are ignored.
