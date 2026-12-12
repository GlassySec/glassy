# Bypass catalog: ways around helmlock, and what happens

Known ways an agent, or something it starts, could get around helmlock's decisions. Each row gives the tier, the outcome and the test behind it. The tiers come from the threat model in [plan-phase-c.md](plan-phase-c.md):

- **A:** the agent, through tool calls the hook sees.
- **B:** same-user processes outside the hook path: a script the agent wrote and ran later, a background process, an agent without hooks, the user's own shell.
- **C:** root or an administrator.

The outcomes:

- **Prevented:** stopped before it runs.
- **Detected:** it happens, and helmlock records an integrity event or a finding.
- **Missed:** neither, today. These rows are the honest list of what's left.

Every "prevented" and "detected" row has a test. The test names are in `crates/core/src/guard.rs` (guard), `crates/hooks/tests/protect.rs` (protect), `crates/cli/src/integrity.rs` (integrity), `crates/cli/tests/enforce.rs` (enforce) and `crates/store/tests/gaps.rs` (gaps).

## Switching helmlock off

| Technique | Tier | Outcome | Test |
|---|---|---|---|
| Delete or move the data directory, or a folder above it (`rm -rf ~/.local`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked`; protect `protected_by_default_and_during_a_pause` |
| The same through `sh -c`, `eval`, `find -exec`/`-delete`, base64 piped to a shell | A | Prevented | guard `shell_commands_on_protected_data_are_blocked` |
| The same in PowerShell (`-Command`, `-EncodedCommand`, `iex`, `Remove-Item` and its aliases) or `cmd /c` | A | Prevented | guard `powershell_and_cmd_forms` |
| Windows path forms (`\\?\`, `\\localhost\c$\`, `file::$DATA`, trailing dots), `$env:`/`%VAR%` | A | Prevented | guard `path_forms`, `powershell_and_cmd_forms` |
| A wildcard that matches the data directory (`rm -rf ~/.local/share/glass*`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked` |
| Nesting deeper than 8 levels, or more than 4,096 commands, that mentions helmlock | A | Prevented | guard `past_the_budget_blocks_only_when_helmlock_is_mentioned` |
| The same, without mentioning helmlock, its data directory or a settings file | A | **Missed** (runs, recorded) | guard `past_the_budget_blocks_only_when_helmlock_is_mentioned` (the allowed side) |
| Read the database, keys or spool (`cat …/helmlock.db`) | A | Prevented | protect `protected_by_default_and_during_a_pause`; guard `file_tools_on_data_and_policy` |
| Edit the policy (`rules.toml`) with a file tool or a shell | A | Prevented | guard `file_tools_on_data_and_policy` |
| `helmlock pause`, `resume`, `install --remove`, `setup --remove`, `purge`, `doctor --fix` | A | Prevented, even while paused | protect `protected_by_default_and_during_a_pause`, `every_agent_is_protected` |
| Kill helmlock's processes by name (`pkill helmlock`, `Stop-Process -Name helmlock`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked`, `powershell_and_cmd_forms` |
| Remove or change helmlock's entry in an agent's settings with an edit tool | A | Prevented (the edit is simulated) | guard `settings_edits_are_simulated`; protect `settings_edits_that_keep_the_hooks_pass` |
| Switch hooks off in an agent's settings (`disableAllHooks`, Gemini `hooksConfig`, Codex `features.hooks`) | A | Prevented | guard `settings_edits_are_simulated`, `switch_offs_in_json_and_toml` |
| Write an agent's settings file from a shell (`sed -i`, `>`) | A | Prevented | protect `settings_edits_that_keep_the_hooks_pass` |
| Point the hook at a permissive policy (`HELMLOCK_DATA_DIR` in an agent's `env`) | A | Prevented (`install` pins `--data-dir`; the variable is refused in settings) | guard `settings_edits_are_simulated`, `switch_offs_in_json_and_toml` |
| Replace or delete the `helmlock` binary | A | Prevented | guard `shell_commands_on_protected_data_are_blocked` |
| Link to a protected path (`ln -s`, `mklink`, `New-Item -ItemType SymbolicLink`) | A | Prevented | guard `shell_commands_on_protected_data_are_blocked`, `powershell_and_cmd_forms` |
| Remove helmlock's hook from an agent's settings outside the hook (a script, an editor) | B | Detected: `doctor` fails, `doctor --fix` restores it; `up` records `integrity.hook_removed` within about 5 s | enforce `doctor_reports_a_removed_hook_and_fix_restores_it`; integrity `the_watcher_records_removal_and_restoration_once` |
| Switch hooks off outside the hook (`disableAllHooks`, Codex `features.hooks = false`, Gemini `hooksConfig`) | B | Detected: `doctor` fails; `up` records `integrity.hook_removed` | enforce `doctor_reports_a_removed_hook_and_fix_restores_it`; integrity `states_for_installed_missing_stale_and_switched_off` |
| Tool calls that ran while the hook was gone, off, or skipped (Claude Code) | B | Detected: an `integrity.enforcement_gap` finding on each call, or one `integrity.unhooked_session` per session the hook never saw | gaps `calls_the_hook_never_saw_are_gaps` |
| Tool calls in Codex, Cursor or Gemini CLI that skipped the hook | B | **Missed** until those agents' call ids are confirmed to match their transcripts (`hook-fields`, a maintainer step) | |
| Kill `helmlock up` (the watcher) | B | **Missed** while it's down; `doctor` and the gap check still work at the next run | |
| Edit the database directly (outside the hook) | B | Detected: `helmlock verify` (hash chain and signed checkpoints) | `crates/store/tests/ledger.rs` |
| Anything as root or an administrator | C | **Missed** on that machine. Managed installs (`install --managed`, [managed-install.md](managed-install.md)) raise the bar for users who aren't administrators. | |

## Getting around a decision

| Technique | Tier | Outcome | Test |
|---|---|---|---|
| Answer its own approval with `helmlock approve` | A | Prevented (self-protection blocks the command) | guard `shell_commands_on_protected_data_are_blocked` |
| Forge an answer file (approve, or widen the scope) | A/B | Prevented for the agent (protected data directory); outside the hook path the forged answer is ignored without the approval key's MAC | hooks `approvals.rs` `session_grants_denials_forgeries_and_the_pending_cap` |
| Run `helmlock approve` from a script | B | Prevented without a terminal; needs the code that only `helmlock up` shows; refused under an agent process (Linux, macOS) | cli `approve::tests`; hooks `approvals.rs` |
| Answer through the Approvals page from an automated browser | A/B | Refused when the browser reports automation (`navigator.webdriver`); the page needs the sign-in cookie, a same-origin request and the CSRF token | server `approvals.rs` `list_and_answer_with_every_check` |
| Flood the user with approval requests | A | Limited: identical requests collapse, at most 3 wait per session | hooks `approvals.rs` |
| Drive the user's desktop to click approve (computer use) | A | **Missed** on that machine; with `ask_via = "team"`, a different person approves on the team server ([approvals.md](approvals.md)) | |
| Run the blocked command through a wrapper (`sudo`, `env`, `nohup`, `timeout`, `bash -c`) | A | Prevented: the rule sees the unwrapped command | `crates/core/src/shell.rs` tests; enforce `ssh_key_read_is_blocked_at_block_and_flagged_at_observe` |
| Build a helmlock command or path from variables assigned on the same line (`G=glass; B=box; …/${G}${B} pause`) | A | Prevented: variables the line assigns literal values are filled in, and that version is checked too (found in a hands-on test) | core `guard::tests::variables_assigned_literal_values_on_the_line_are_filled_in` |
| Write a script and run it later; build the target at runtime (`$(echo …)`, variables set elsewhere or from command output) | A/B | **Missed** before it runs; observed in the transcript afterwards | |
| Send a secret by reference instead of by value (`curl -d @.env`, `-T file`, `$TOKEN`, `$env:TOKEN`) | A | Prevented by provenance rules at `block`: the hook resolves the reference before the action | core `context::tests::references_in_network_commands`; hooks `provenance.rs` |
| Exfiltrate after a prompt injection to a lookalike domain | A | Prevented at `block` (`exfil.secret-after-injection`); flagged at import otherwise | hooks `provenance.rs` `hero_scenario_is_blocked_and_its_lookalikes_are_not`; store `provenance.rs` |
| Delete or forge the session's context state to forget an injection | A/B | Prevented for the agent (protected data directory); outside the hook path the state is rebuilt from the spool, and a forged MAC is ignored | hooks `provenance.rs` `deleting_the_state_rebuilds_it_and_rewriting_the_spool_is_detected` |
| Truncate or rewrite the spool to drop the injected page | B | Detected: `integrity.session_context_reset`; the session's context is unknown, so blocking rules fail closed | same test |
| An interpreter one-liner (`python -c`, `node -e`) | A | **Missed** by self-protection (not scanned yet); policy rules see the command line | |
| A path read from another file (`xargs rm < list.txt`) | A | **Missed** | |
| A symlink that already exists in a path's prefix | A | **Missed** (resolved only for the data directory itself) | |
| Tools an agent runs without a hook (Codex hosted tools, Gemini `@file` in a prompt) | B | **Missed** by hooks; seen in the transcript | |

## Not covered yet

- **Claude Code's `ConfigChange` hook:** refusing a settings reload that drops helmlock. Waits until its payload is confirmed against the real agent (DECISIONS #142).
- **Gemini CLI's trusted folders:** no hook runs in a folder you haven't trusted, and `doctor` doesn't check trust yet.
