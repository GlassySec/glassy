# Managed install (MDM)

On computers an organization administers, `helmlock install --managed` sets helmlock up system-wide, as root or administrator, in places the computer's users can't change. Run it from an MDM (Jamf Pro, Kandji, Intune) or your configuration management. Sample scripts are in [`docs/mdm/`](mdm/).

```bash
sudo helmlock install --managed \
  --server https://helmlock.example.com --org acme \
  --policy-key <64 hex digits> \
  [--policy-file org-policy.json] [--no-pause] [--lock] [--agent claude-code ...]
helmlock doctor --managed
```

- `--policy-key` is the first line of `helmlock server policy key --org acme` on the team server.
- `--policy-file` is a signed copy of the organization's policy, the JSON from `GET /api/v1/policy`. With it, the policy floor holds from the first minute, before the computer ever syncs. It must verify with `--policy-key`, or nothing is written.
- `--remove` takes everything out again; `--dry-run` shows what would change.

## What it writes

| What | Linux | macOS | Windows |
|---|---|---|---|
| The binary (hooks call this copy) | `/usr/local/bin/helmlock` | `/usr/local/bin/helmlock` | `%ProgramFiles%\helmlock\helmlock.exe` |
| `managed.toml`, `org-policy.json` | `/etc/helmlock/` | `/Library/Application Support/helmlock/` | `%ProgramData%\helmlock\` |
| Claude Code (a managed settings drop-in) | `/etc/claude-code/managed-settings.d/helmlock.json` | `/Library/Application Support/ClaudeCode/managed-settings.d/helmlock.json` | `%ProgramFiles%\ClaudeCode\managed-settings.d\helmlock.json` |
| Codex CLI (system hooks) | `/etc/codex/hooks.json` | `/etc/codex/hooks.json` | `%ProgramData%\OpenAI\Codex\hooks.json` |
| Cursor (enterprise hooks) | `/etc/cursor/hooks.json` | `/Library/Application Support/Cursor/hooks.json` | `%ProgramData%\Cursor\hooks.json` |
| Gemini CLI (system settings) | `/etc/gemini-cli/system-settings.json` | `/Library/Application Support/GeminiCli/system-settings.json` | `%ProgramData%\gemini-cli\system-settings.json` |
| Copilot CLI (policy hooks) | `/etc/github-copilot/policy.d/helmlock.json` | `/etc/github-copilot/policy.d/helmlock.json` | `%ProgramData%\GitHub\Copilot\policy.d\helmlock.json` |

- **Existing files are merged, not replaced.** helmlock adds or updates only its own hook entries and keeps a timestamped backup, as `helmlock install` does.
- **Hook commands carry no data directory.** Each user's hook uses their own default data directory, so one install serves every account on the computer.
- **Pre-tool hooks fail closed** where the agent supports it. The hook timeout leaves room for team approvals.
- **`--lock`** also sets Claude Code's `allowManagedHooksOnly`, so users and projects can't add or switch off hooks.
- **For Codex CLI,** to stop users switching hooks off, also set `allow_managed_hooks_only = true` and `[features] hooks = true` in its managed `requirements.toml`. helmlock doesn't edit that file, because it holds your other Codex requirements.
- **Gemini CLI** lets any user or project layer disable a system hook by name (`hooksConfig.disabled`). Its documentation says system settings aren't a security boundary. `helmlock doctor` reports a disabled hook.

### `managed.toml`

```toml
server = "https://helmlock.example.com"
org = "acme"
policy_key = "<64 hex digits>"
allow_pause = false
```

While it exists:

- **The key and organization are pinned here.** A user's `team.json` (from `helmlock login`) can't swap them. `helmlock login` is refused for any other server, or if the server's key differs from the pinned one.
- **The organization's policy floor holds from the managed copy** of `org-policy.json`, even if the user deletes their own copy or logs out. Sync still updates the user's copy, and the newer verified version wins.
- **`allow_pause = false` (`--no-pause`)** makes `helmlock pause` refuse and the hook ignore any pause.

The hook reads `managed.toml` from the fixed system directory. Nothing in the environment can redirect it, so an agent can't point it elsewhere through a project's settings.

## `helmlock doctor --managed`

It checks that:

- `managed.toml` parses and pins a key;
- the managed policy copy verifies;
- every agent's managed file has helmlock's hooks;
- on Linux and macOS, every file and every directory above it is owned by root and not writable by group or others (a sticky world-writable directory such as `/tmp` is allowed).

It exits non-zero on any problem, so an MDM reports it.

**On Windows** ownership isn't checked yet; it prints a note instead. The sample Intune script sets the ACLs with `icacls`: Administrators and SYSTEM may write, Users may read.

## Limits

- **An administrator of the computer can undo all of this.** Managed install protects against the computer's ordinary users and their agents, not against its administrators.
- **Agents' managed locations change between versions.** The paths above follow each agent's documentation as of 2026-12. Confirm them on a test machine before a fleet rollout (`docs/MAINTAINER_TODO.md`).
- **Installer packages** (pkg, MSI) aren't built yet. Deploy the binary with your MDM, then run the script.
