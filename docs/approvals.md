# Approvals: asking you before an agent acts

When a rule is set to `ask`, the action waits for a person. glassbox makes sure you're asked even when the agent has no prompt of its own, and that the agent can never answer for you.

**Status (Phase C, C3): done.** Requests and signed answers, grants, the Approvals page, desktop notifications, `glassbox approve` at a terminal, answers given at the agent's own prompt (inferred), and a receipt for every step.

## Who asks

| Agent | How you're asked |
|---|---|
| Claude Code | Claude Code's own permission prompt. In sessions that never prompt (`bypassPermissions`, `dontAsk`), or for rules with `ask_via = "glassbox"`, glassbox asks instead. |
| Cursor | Cursor's own prompt for shell commands and MCP calls; glassbox asks for everything else. |
| Codex CLI, Gemini CLI | glassbox asks (these agents can't prompt from a hook). |

**When glassbox asks:**
1. The hook writes an approval request and waits, 60 seconds by default.
2. You see it in three places: glassbox's UI, a **desktop notification**, and `glassbox up`'s terminal. In the UI, every page shows a banner with what the agent wants and a link to answer, the **Approvals** item in the sidebar shows how many are waiting, and so does the browser tab's title (`(1) glassbox`), so a background tab tells you too. The Approvals page (live), the notification and the terminal show the one-sentence "why", the action, and a short code. The notification can be missed or silenced by the system, so don't rely on it alone.
3. Answer on the Approvals page, or in your own terminal with `glassbox approve <id>` (it asks for the code).
4. With no answer in time, the agent is told: "Approval requested (id `apr_…`). Tell the user what you need and why, then stop. If they approve, retry the same action." The request stays open for 15 minutes, so if you approve it later, the agent's retry of the same action goes through.

If `glassbox up` isn't running, nobody can be asked. The action is denied at once, and the agent is told to ask you to start `glassbox up`.

## Answering

On the **Approvals** page, choose the scope and press Approve or Deny. At a terminal:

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
3. **`glassbox approve` needs a real terminal.** There's no `--yes`. It also asks for the short code, which only people see (the Approvals page, the notification, `glassbox up`'s terminal), never anything the agent receives.
4. **The Approvals page** needs the sign-in cookie, a same-origin request and a per-launch CSRF token. It refuses answers from a browser that reports automation (`navigator.webdriver`): a speed bump, not a boundary.
5. **`glassbox approve` won't run under an agent:** it refuses when a parent process is a known agent (Linux and macOS; best effort).
6. **Answers record how they were given:** channel, OS user, and time to answer. An answer given within 2 seconds of the request is marked suspicious.

**Limit:** an agent that drives your desktop (computer use) can do what you can. Where that matters, use team approval: a different person answers on the team server (below).

## Choosing who asks

A rule can insist that glassbox asks, even where the agent has its own prompt. glassbox's answers are signed and say who answered; the agent's prompt is only inferred from what happens next.

```toml
[decisions]
"rce.pipe-to-shell" = { decision = "ask", ask_via = "glassbox" }
```

`ask_via` is `native` (the default: the agent's prompt where it has one), `glassbox`, or `team` (a teammate answers on the team server; below). On a computer that isn't logged in to a team server, `team` is the same as `glassbox`.

## Team approvals

With `ask_via = "team"`, usually set in the organization's policy ([team-policy.md](team-policy.md)), someone other than the developer decides:

1. The hook records the request as a **team request** and waits (up to `inline_wait_secs`).
2. `glassbox up` forwards it to the team server with the computer's device token. The code and the local MAC stay on the computer. The hook itself never touches the network.
3. The server shows it on its **Approvals** page to the organization's owners and admins, and posts a Slack message with a link to each Slack destination. Text from the request is escaped, never a mention or a link.
4. **Someone other than the requester** answers. The requester sees their own request but can't answer it, members can't answer, and a request is answered once. The answer is logged in the access log.
5. The server **signs the answer** with the organization's policy key. `glassbox up` brings it back, and the hook accepts it only if the signature verifies with the key pinned at `glassbox login` and it names the same request, action and session.

- **Nothing local can answer a team request.** `glassbox approve` and the local Approvals page refuse it. An answer file written with the local approval key but without the server's signature is ignored. An answer that fails verification is recorded as `team_answer_invalid`.
- **If nobody answers in time,** the agent is told a teammate was asked and to retry after approval, as for local requests. A late approval lets the retry through.
- **Limits:** requests stay open at most an hour on the server, a device can have 20 open, and a `window` grant lasts up to 24 hours.
- **What the server sees:** the redacted summary, the "why", the rules, the agent, session id and project path. That is the same as a synced decision receipt.
- **Not yet:** answering from Slack itself (interactive buttons need an inbound, signed Slack endpoint; D16), and per-rule approver roles. Owners and admins answer everything.

## Answers at the agent's own prompt

When the agent asks you itself, glassbox doesn't see your answer. It records the request, then infers the answer from the call's next event: the tool ran (approved), or it failed or was refused (denied). These receipts say "the user at the agent's prompt (inferred)".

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

Once any rule asks, pre-tool hooks need a timeout long enough to wait: the inline wait plus 30 seconds. `glassbox policy set` and `policy preset` update installed hooks themselves; after editing `rules.toml` by hand, run `glassbox install` again.

**The hook never outwaits the agent.** Most agents kill a hook at its timeout and then let the action run. So the hook command carries the timeout it was installed with (`--pre-timeout`), and the hook stops waiting 2 seconds before it. A hook installed before any rule asked has no `--pre-timeout` and is assumed to have the short default (5 seconds in Claude Code, 10 elsewhere). When the wait is cut short, the agent is denied, the request stays open, and an approval given later lets the retry through, exactly as after a normal timeout. The agent is also told that `glassbox install` would let it wait.
