# Approvals: asking you before an agent acts

When a rule is set to `ask`, the action waits for a person. glassbox makes sure you're asked even when the agent has no prompt of its own, and that the agent can never answer for you.

**Status (Phase C):**
- **C3a (done):** requests and signed answers, grants, `glassbox approve` at a terminal, and a receipt for every step.
- **C3b (next):** an Approvals page in the local UI, desktop notifications, and recording answers given at the agent's own prompt.

## Who asks

| Agent | How you're asked |
|---|---|
| Claude Code | Claude Code's own permission prompt. In sessions that never prompt (`bypassPermissions`, `dontAsk`), glassbox asks instead. |
| Cursor | Cursor's own prompt for shell commands and MCP calls; glassbox asks for everything else. |
| Codex CLI, Gemini CLI | glassbox asks (these agents can't prompt from a hook). |

**When glassbox asks:**
1. The hook writes an approval request and waits, 60 seconds by default.
2. `glassbox up` shows the request in its terminal: the one-sentence "why", the action, and a short code.
3. In your own terminal, run `glassbox approve <id>`, type the code, and answer.
4. With no answer in time, the agent is told: "Approval requested (id `apr_…`). Tell the user what you need and why, then stop. If they approve, retry the same action." The request stays open for 15 minutes, so if you approve it later, the agent's retry of the same action goes through.

If `glassbox up` isn't running, nobody can be asked. The action is denied at once, and the agent is told to ask you to start `glassbox up`.

## Answering

```bash
glassbox approve                      # the only request waiting, or a list
glassbox approve apr_1a2b3c4d         # a specific one
glassbox approve apr_1a2b3c4d --deny
glassbox approve apr_1a2b3c4d --scope session          # this action, for the rest of the session
glassbox approve apr_1a2b3c4d --scope window --for 2h  # this action, any session, for 2 hours
```

| Scope | Covers |
|---|---|
| `once` (default) | This call only. It's used up by the action it lets through. |
| `session` | The same action in the same session. |
| `window` | The same action in any session, until the time you set (at most 24 hours). |

- **"The same action"** means the same kind and tool, and the same command (with whitespace collapsed), path, URL or input.
- **A denial** also stops retries of the same action in that session until the request expires.

## What you see

- **Why:** one sentence built only from glassbox's own facts: the rule's title and explanation, plus the session context for provenance rules. For example: "a secret seen in `.env` going to a domain first contacted this session, after content from `docs.example.test` looked like a prompt injection". It never includes text the agent wrote.
- **The action**, redacted and truncated, and the rules that matched.

## The agent can never answer its own approval

Each layer below is bypassable by something on its own; together they cover every path we know of.

1. **Answers are MAC-signed** with a private approval key (`keys/approval.key`). The hook accepts nothing else, so a forged answer file is ignored.
2. **Self-protection** keeps agents from reading the key, writing the approvals folder, and running `glassbox approve` or `glassbox up` ([self-protection.md](self-protection.md)).
3. **`glassbox approve` needs a real terminal.** There's no `--yes`. It also asks for the short code, which only `glassbox up`'s terminal shows, never anything the agent receives.
4. **It won't run under an agent:** it refuses when a parent process is a known agent (Linux and macOS; best effort).
5. **Answers record how they were given:** channel, OS user, and time to answer. An answer given within 2 seconds of the request is marked suspicious.

**Limit:** an agent that drives your desktop (computer use) can do what you can. Where that matters, team approval by a different person comes in C8.

## Flooding

- **Collapsed requests:** a repeated request for the same action in the same session reuses the open one.
- **A cap per session:** at most 3 requests can wait per session; past that, the agent is told to explain and wait.

## Records

Every step is a signed receipt in the ledger and a row in the `approvals` table:
- `requested`: the hook asked;
- `answered`: a person answered, with how and how fast;
- `used`: an approval let an action through, or a denial stopped it;
- `timed_out`: the hook stopped waiting;
- `refused`: nobody could be asked, or too many requests were waiting.

## Settings

In `rules.toml`:

```toml
[approvals]
inline_wait_secs = 60          # how long the hook waits for an answer
request_ttl_secs = 900         # how long a request stays open
max_window_hours = 24          # the longest window grant
max_pending_per_session = 3
```

Once any rule asks, re-run `glassbox install`. Pre-tool hooks then get a timeout long enough to wait: the inline wait plus 30 seconds.
