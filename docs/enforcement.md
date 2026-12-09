# Enforcement: decisions before the action

glassbox can now act **before** an agent's tool call runs, not only record it afterwards. Every rule has a decision, and **every rule observes by default**: nothing changes until you switch a rule yourself.

**Status (Phase C):**
- **Supported now:** Claude Code (C1a); Codex CLI, Cursor and Gemini CLI (C1b); Copilot CLI (C5). What glassbox sees in each is in [enforcement-coverage.md](enforcement-coverage.md), generated from the code. The last four follow their documented hook formats and are still to be confirmed against the real agents (see "Checking the formats" below).
- **Also done:** hook latency (C1c), self-protection (C4a) and its detection side (C4b: `doctor`, the settings watcher, enforcement gaps), and provenance rules (C2, [provenance.md](provenance.md)).
- **Next:** informed approvals (C3), SIEM export and the rest of Phase C. See [plan-phase-c.md](plan-phase-c.md).

## Decisions

| Decision | Before the action | The user sees | The agent sees |
|---|---|---|---|
| `observe` (default) | Runs; recorded and flagged, as always | nothing new | nothing |
| `warn` | Runs | a warning in the agent | nothing |
| `guide` | Runs | the warning | the rule's guidance, as context for its next step |
| `ask` | Waits for the user's approval (the agent's own prompt where it has one; see the table under Setup) | the approval prompt | the message and guidance, if denied |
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
- **Session history (provenance):** rules can decide on what happened earlier in the session, for example "a secret leaves after a prompt injection" ([provenance.md](provenance.md)). `secret_flow` works before the action too. `first_seen` and inventory changes still flag only at import; before the action, use `first_contact`.

## Setup

```bash
glassbox install --dry-run          # what would change, for every agent found on this machine
glassbox install                    # or: --agent codex (repeatable)
glassbox install --remove           # take glassbox's hooks out again
```

`install` edits each agent's own hook config.
- **Safe to re-run:** it backs the file up first, and only adds, updates or removes glassbox's entries. Re-running it changes nothing, and other hooks are never touched.
- **Claude Code:** `glassbox setup claude-code` still works. Re-run either command after upgrading: installs from before Phase C used an asynchronous `PreToolUse`, which can't enforce.
- **Fail-closed:** once any rule asks or blocks, pre-tool hooks **fail closed** where the agent supports it (Claude Code and Codex `onFailure`, Cursor `failClosed`), so a broken or deleted glassbox binary blocks instead of silently allowing. While everything only observes, they fail open, so a broken install never blocks your agent.
- **Kept in step with your policy:** `glassbox policy set` and `policy preset` update the hooks already installed in each agent (fail-closed, and a pre-tool timeout long enough to wait for an approval), keeping the binary and data directory they run, with a backup. After editing `rules.toml` by hand, run `glassbox install` again; `glassbox doctor` says when the hooks are behind the policy.

| | Claude Code | Codex CLI | Cursor | Gemini CLI |
|---|---|---|---|---|
| **Config written** | `~/.claude/settings.json` | `~/.codex/hooks.json` | `~/.cursor/hooks.json` | `~/.gemini/settings.json` |
| **Decides before** | every tool (`PreToolUse`) | shell, `apply_patch`, MCP and local tools (`PreToolUse`) | shell, MCP, file reads (their own hooks); other tools (`preToolUse`) | every tool (`BeforeTool`) |
| **`block`** | JSON deny + reason | exit 2 + reason | exit 2 + JSON deny + reason | exit 2 + reason |
| **`ask`** | Claude Code's own prompt (glassbox asks in sessions that never prompt) | glassbox asks ([approvals.md](approvals.md)) | Cursor's own prompt for shell and MCP; glassbox asks otherwise | glassbox asks |
| **`guide`** (guidance to the model) | before the tool | before the tool | with the tool's result (post hooks) | with the tool's result (`AfterTool`) |
| **`warn`** | `systemMessage` | `systemMessage` | `user_message` | `systemMessage` |
| **Fails closed when a rule enforces** | yes (`onFailure`) | yes (`onFailure`) | yes (`failClosed`) | no switch exists |
| **After install** | nothing | approve the hook in Codex's `/hooks` (Codex runs new hooks only after review) | nothing (reloads automatically) | restart; hooks don't run in folders you haven't trusted |

- **Records under the right agent:** several agents also run hooks from Claude Code's settings (Cursor does by default, and so does Devin CLI). glassbox recognizes such callers and records their calls under the right agent.
  - Cursor's calls are decided with Cursor's protocol.
  - Devin CLI is recorded but never enforced (no protocol yet).
- **Other agents' sessions** still come from their own transcripts. Their hook payloads add the decisions, but are never imported as Claude Code sessions.

### Checking the formats

The Codex, Cursor and Gemini CLI formats come from their documentation (checked 2026-12-06), and these agents change fast. To check them against your installed versions without sharing any data:

1. `glassbox install`, then use the agent for a minute in a scratch folder.
2. `glassbox hook-fields --agent codex` (or `cursor`, `gemini-cli`) prints the event names and field names glassbox received, **never the values**. That output is safe to share in a bug report.
3. Optionally, set a rule to `block` (for example `"secret-read.ssh" = "block"`) and ask the agent to read `~/.ssh/id_rsa` in that scratch folder. It should be stopped with glassbox's message.

**Speed.** The target is a p99 under 30 ms for a decision, measured the way an agent sees it: by spawning the real `glassbox hook` process with a realistic payload (`crates/cli/examples/bench_hook.rs`).
- **Linux:** a release build in the dev container, 300 runs per scenario, 2026-12-08:

  | Scenario | p50 ms | p99 ms |
  |---|---|---|
  | Default policy (fast path: nothing can stop it, so it only records) | 2.1 | 4.8 |
  | One rule at `block`, matching command | 5.3 | 11.3 |
  | Every built-in rule at `block`, matching command | 6.4 | 10.7 |
  | Every built-in rule at `block`, harmless file read | 2.5 | 6.4 |
  | Every built-in rule at `block`, Codex argv command | 3.1 | 7.9 |
  | Provenance rule at `block`, session with 500 tool results | 6.7 | 13.2 |

- **macOS and Windows:** CI runs the same benchmark on every push to `main` (GitHub-hosted runners, 300 runs per scenario, 2026-12-08):

  | Scenario | macOS p50 ms | macOS p99 ms | Windows p50 ms | Windows p99 ms |
  |---|---|---|---|---|
  | Default policy (fast path) | 6.6 | 15.8 | 15.1 | 19.6 |
  | One rule at `block`, matching command | 9.1 | 17.8 | 21.3 | 26.9 |
  | Every built-in rule at `block`, matching command | 9.5 | 15.1 | 21.5 | 25.5 |
  | Every built-in rule at `block`, harmless file read | 6.9 | 10.5 | 16.8 | 20.9 |
  | Every built-in rule at `block`, Codex argv command | 6.9 | 10.0 | 16.9 | 20.2 |

  Each run's summary ("Hook latency") has the latest numbers, and CI fails if any scenario's p99 passes 60 ms (shared runners are noisy, so the gate is looser than the target). Process start-up is slower on Windows, and the agent's own overhead (Git Bash, PowerShell) comes on top.
- **How it stays fast:** a rule's patterns are compiled only when the rule is actually checked, and the hook checks only rules whose decision is above `observe`. Observe-only matches are flagged when the session is imported, as before.

To run the benchmark yourself:

```bash
cargo build --release -p glassbox-agent --bins --examples
target/release/examples/bench_hook --runs 300
```

## Presets and the simulator

**Presets** are starting points. Each one lists what it does **not** stop, because a preset reduces risk; it doesn't make an agent safe.

| Preset | What it does |
|---|---|
| `observe-everything` (default) | Every rule observes. glassbox records and flags, and never interrupts. |
| `developer-safe` | Blocks reading SSH, cloud and key files, recursive deletes outside the project, and `exfil.secret-after-injection`. Asks before remote scripts, force pushes, publishes, and destructive database, disk or infrastructure commands. Guides the agent after a possible prompt injection. |
| `strict` | `developer-safe`, plus it asks before first contact with a domain, uploads, package installs, and edits to CI or agent configuration. Blocks sending a secret the agent saw. |

```bash
glassbox policy preset                     # list them, with what each doesn't stop
glassbox policy preset developer-safe      # show the simulation, then switch rules.toml to it
glassbox policy set secret-read.env-file block
```

- **How a preset is stored:** `rules.toml` gets one line, `preset = "developer-safe"`. Your own `[decisions]` entries still win over the preset's.
- **How edits are written:** both commands keep your comments and a dated backup, and refuse a change that doesn't load.
- **Agents can't run them:** self-protection blocks `policy preset` and `policy set`.

**The simulator** replays your recorded history through a candidate policy, and shows per rule how many actions it would have warned about, guided, asked about or blocked, in how many sessions:

```bash
glassbox policy simulate --preset strict
glassbox policy simulate --set network.new-domain=ask --days 30
glassbox policy simulate --policy candidate.toml --json
```

- **Same logic as the hook:** each event is replayed in the phase the hook saw it, with the same session context (C2). A test checks that the hook and the simulator reach the same decisions on the same session.
- **In the UI:** each rule's page on the Risks screen shows "if set to block: would have blocked N actions in M sessions", with the actions. The UI never changes policy (decision D11): it shows the `rules.toml` snippet and the command to run.
- **Read the counts as exposure:** they describe what actually happened. After a real block, the agent would have done something else.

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
- **Where you see them:** in the session replay, on the event each decision was about ("Blocked by glassbox", "Asked, then denied", "Enforcement paused: would have blocked", …, with the rule, message and guidance), with a count under the session header. Integrity events such as a pause also show there, and the latest ones on the overview. The team server doesn't show them yet.

## Limits (be aware)

- **What hooks don't see:**
  - Codex hooks don't fire for hosted tools such as web search.
  - Gemini CLI reads `@file` references in prompts without a tool call.
  - Codex calls its own hooks "a useful guardrail, not a complete enforcement boundary"; the same is true of glassbox on any agent.
- **Gemini CLI can switch hooks off:** any settings layer can disable a hook by name, and no hook runs in folders you haven't trusted. `doctor` reports a switch-off in your settings or the current project's; it doesn't check folder trust yet.
- **`ask` in a session that never prompts** (`bypassPermissions` or `dontAsk`): Claude Code wouldn't show a prompt, so glassbox asks you instead, through `glassbox up` and `glassbox approve` ([approvals.md](approvals.md)).
- **Self-protection is always on** ([self-protection.md](self-protection.md)). Agents can't read glassbox's data, change your policy, remove or switch off glassbox's hooks, or run commands like `glassbox pause`, even while paused. It can't stop processes outside the hook path, such as a script run later or your own shell. Those are detected instead: `doctor`, a settings watcher in `up`, and enforcement-gap findings for tool calls that ran without a decision. See the [bypass catalog](bypass-catalog.md).
- **A hook sees what the agent sends it.** Commands are parsed (including `bash -c`, `sudo` and PowerShell), but a command built at runtime from variables can hide its target.
