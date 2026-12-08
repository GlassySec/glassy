# Enforcement: decisions before the action

glassbox can now act **before** an agent's tool call runs, not only record it afterwards. Every rule has a decision, and **every rule observes by default**: nothing changes until you switch a rule yourself.

**Status (Phase C):**
- **Supported now:** Claude Code (milestone C1a).
- **Next:** Codex CLI, Cursor and Gemini CLI (C1b).
- **Later:** provenance rules, informed approvals, self-protection, SIEM export and the rest of Phase C. See [plan-phase-c.md](plan-phase-c.md).

## Decisions

| Decision | Before the action | The user sees | The agent sees |
|---|---|---|---|
| `observe` (default) | Runs; recorded and flagged, as always | nothing new | nothing |
| `warn` | Runs | a warning in Claude Code | nothing |
| `guide` | Runs | the warning | the rule's guidance, as context for its next step |
| `ask` | Waits for the user's approval (Claude Code's own prompt) | the approval prompt | the message and guidance, if denied |
| `block` | Doesn't run | the message | the message and the guidance (what to do instead) |

When several rules match, the strictest wins: **block > ask > guide > warn > observe**. The receipt lists every matched rule.

## Switching a rule

In `rules.toml` in the data directory (the same file as custom rules):

```toml
[decisions]
"secret-read.ssh" = "block"
"rce.pipe-to-shell" = { decision = "ask", guidance = "Download the script first and show it to the user." }
```

Every built-in rule comes with a message and guidance written for it, and you can override both per rule. Your own rules can set `decision`, `message`, `guidance` and `phase` directly; the header of [`default.toml`](../crates/core/rules/default.toml) lists every field.

**Check before you switch:**

```bash
glassbox policy test 'cat ~/.ssh/id_rsa'        # a shell command
glassbox policy test --read ~/.aws/credentials   # a file read
glassbox policy test --url https://example.com   # a web fetch
glassbox policy test --payload hook.json         # a raw Claude Code hook payload
```

It prints the decision, the matched rules, the message and the exact reply Claude Code would get. It runs and records nothing. Exit code: 0 allowed, 1 asked, 2 blocked.

## What can be prevented

- **Before a tool runs** (`PreToolUse`), rules on the command, path, URL or tool can do anything up to `block`.
- **After a tool runs:** rules that need the tool's output (`output` patterns and the prompt-injection detector) can only `observe`, `warn` or `guide`. Setting `ask` or `block` on such a rule is refused when the policy loads, because it would promise prevention that can't happen. Their receipts say **detected, not prevented**.
- **Not yet available in the hook:** conditions that need session history (`first_seen`, `secret_flow`, inventory changes) don't match before the action until milestone C2 adds session context. They still flag at import.

## Setup

`glassbox setup claude-code` installs the hook. The `PreToolUse` hook is **synchronous**, so Claude Code waits for the decision. The other hooks only record, run in the background, and never slow the agent. Re-run `setup` after upgrading: installs from before Phase C used an asynchronous `PreToolUse`, which can't enforce.

**Speed:** with the default policy, the hook takes the fast path. Nothing above `observe` can apply, so it only records, exactly as before. The target is p99 under 30 ms for a decision; milestone C1c measures and publishes it.

## When glassbox itself fails

If the hook can't decide normally (a crash, or its internal 2-second budget runs out), it falls back to a fail mode:

| The strictest rule that could apply is… | Default |
|---|---|
| `observe`, `warn`, `guide` | **open:** allow, record the error |
| `ask`, `block` | **closed:** deny, with a message saying how to pause |

"Could apply" is judged from the event kind and tool only, so an unrelated `block` rule never makes a failure close. You can change the defaults:

```toml
[fail]
block = "open"
```

**A broken `rules.toml` never silently weakens enforcement.**
- glassbox keeps the last policy that compiled (`policy.lkg.toml`) and uses it until the file is fixed.
- Without one, it uses the built-in rules, which only observe.
- The fallback is recorded once as an integrity event.

## Pause

```bash
glassbox pause --for 30m --reason "incident 42"   # default 1 hour, at most 24
glassbox resume
```

- **What it does:** a pause suspends enforcement, not recording. Receipts say what *would* have happened, and Claude Code shows "enforcement is paused; this would have been `block`…".
- **Integrity:** the pause file carries its expiry and a MAC under a private key, so writing the file by hand can't fake or extend a pause. Pause and resume are recorded as integrity events.

## Receipts

Every decision above `observe`, and every fail-mode decision, leaves a receipt.
- **Where it goes:** the hook writes it as a line in the session's spool. The next import chains it in the tamper-evident ledger and adds it to the `decisions` table, linked to the tool call it was about.
- **Signatures:** `ask` and `block` receipts are signed with the ledger's checkpoint key, once that key exists (after the first `glassbox up` or `import`).
- **Checkpoints:** a signed checkpoint is forced right after any block, so those records are never in the "newer than the last checkpoint" gap.
- **Contents:** the action (a short, redacted summary), every matched rule and where its decision came from, the message and guidance, the policy fingerprint, whether it was paused, any fail mode, and the decision's latency.

## Limits (be aware)

- **Claude Code only, for now.** Codex CLI, Cursor and Gemini CLI follow in C1b.
- **`ask` in a session that never prompts** (`bypassPermissions` or `dontAsk`): Claude Code wouldn't show a prompt, so glassbox denies and explains instead. Approving outside the agent comes in C3.
- **No self-protection yet.** Until milestone C4, an agent could, in principle, edit `rules.toml`, run `glassbox pause`, or remove the hook. Recording still shows it if it does.
- **A hook sees what the agent sends it.** Commands are parsed (including `bash -c`, `sudo` and PowerShell), but a command built at runtime from variables can hide its target.
