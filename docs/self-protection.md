# Self-protection: an agent can't switch glassbox off

Once glassbox can block an agent, the agent has a reason to switch glassbox off, or may simply do it when asked to "make the hook stop blocking me". Self-protection stops that, for every agent glassbox hooks into (Claude Code, Codex CLI, Cursor, Gemini CLI).

- **Always on.** It's compiled into the binary, evaluated before every rule, and not configurable. It's the one exception to "observe by default" (decision D1): it touches only glassbox's own files, settings and commands.
- **Stays on during `glassbox pause`.** Otherwise a pause would be a way to switch glassbox off.
- **Fails closed.** If the check itself crashes, the action is stopped.
- **Leaves a record.** Each stopped action leaves a receipt with a `self-protection.*` rule, like any other block.

## What is protected

| What | Agents can't… | Agents can still… |
|---|---|---|
| glassbox's data directory: database, keys, spool, state, pause file, team token | read, write, move or delete anything in it, or any folder above it (`rm -rf ~/.local`) | |
| Your policy (`rules.toml`, `policy.toml`, the last-known-good copy) | change, move or delete it | read it |
| Hook entries in each agent's settings (`~/.claude/settings.json` and `settings.local.json`, `~/.codex/hooks.json` and `config.toml`, `~/.cursor/hooks.json`, `~/.gemini/settings.json`, and the same files in the current project) | remove or change glassbox's entries, or switch hooks off (`disableAllHooks`, Gemini's `hooksConfig`, Codex's `[features] hooks = false`, `GLASSBOX_*` variables in an agent's `env`); write these files from a shell | read them, and edit everything else in them with the agent's own edit tools (glassbox checks the file as it would be after the edit) |
| The `glassbox` binary the hooks run | replace or delete it | run its read-only commands |
| `<project>/.glassbox/` | change it | read it |
| glassbox's commands | run `pause`, `resume`, `install`, `setup`, `purge`, `up`, `server`, `login`, `logout`, `sync`, `hook`, `policy set`, `doctor --fix`, `export --no-redact` | run `--version`, `search`, `verify`, `doctor`, `policy test`, `demo`, `hook-fields`, `import`, `export` |
| glassbox's processes | `kill`/`pkill`/`killall`/`taskkill`/`Stop-Process` aimed at them by name | |

**Exact paths:**
- **Data directory:** `install` writes its absolute path into every hook command (`--data-dir`), so a project's agent settings can't point the hook at a different, permissive policy.
- **Agent configuration:** the hook reads each agent's config-directory variables (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `CURSOR_CONFIG_DIR`, `GEMINI_CLI_HOME`) to find its settings files.

## How commands are read

Shell commands are split into simple commands (pipelines, `&&`, `;`, subshells, `$(…)`), with wrappers like `sudo`, `env`, `nohup` and `timeout` removed. glassbox then looks inside:
- **POSIX shells:** `bash`/`sh`/`zsh`/`dash`/`ksh`/`fish -c "…"`, `eval`, `exec`, `su -c`, `script -c`, `busybox`, `find -exec`/`-delete`, and `echo <base64> | base64 -d | sh` (decoded and checked).
- **PowerShell:** `powershell`/`pwsh -Command`, **`-EncodedCommand`** (decoded), `Invoke-Expression`/`iex`, `Invoke-Command -ScriptBlock`, `Start-Process`, `Start-Job`, and the item cmdlets and their aliases (`Remove-Item`/`ri`/`del`/`rd`, `Move-Item`/`mi`, `Rename-Item`, `New-Item -ItemType SymbolicLink`).
- **cmd.exe:** `cmd /c`, `/k` and `/r`.

**Limits:** up to 8 levels of nesting and 4,096 commands. A command past those limits, or one encoded in a way glassbox can't decode, is **stopped only if its text mentions glassbox, its data directory or an agent settings file**; otherwise it runs and is recorded as usual.

**Path forms** are normalized before comparison:
- **Home directory and variables:** `~`, `$HOME`, `${HOME}`, `$XDG_DATA_HOME`, `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%` and `$env:…` are expanded, and relative paths are resolved against the agent's working directory.
- **Windows path forms:** both separators, `\\?\`, `\\.\`, `\\localhost\c$\`, alternate data streams (`file::$DATA`), trailing dots and spaces.
- **macOS:** `/private/var` and `/private/tmp`.
- **Case:** comparison ignores case.
- **Wildcards and parents:** a wildcard that could match a protected path (`rm -rf ~/.local/share/glass*`) is caught, and so is deleting or moving a folder that contains one.
- **Links:** creating a link to a protected path (`ln -s`, `mklink`, `New-Item -ItemType SymbolicLink`) is stopped.

## What self-protection can't stop

| Who | Outcome |
|---|---|
| **The agent, through tools the hook sees** | **Prevented**, within the parser's reach (above). |
| **Same-user processes outside the hook path:** a script the agent wrote and ran later, a background process, an agent without hooks, your own shell | **Not prevented.** Detection follows in milestone C4b: hook-integrity checks in `glassbox doctor`, a settings watcher, and findings for tool calls that ran without a decision. The ledger and the team server's chain checks already show tampering with records. |
| **Root or an administrator** | Nothing on the machine. Managed installs (root-owned policy and hooks, milestone C8) raise the bar for developers who aren't administrators. |

### Known gaps

- **Symlinks** that already exist in a path's prefix aren't resolved, except for the data directory itself.
- **Interpreter one-liners** (`python -c`, `node -e`) aren't scanned yet.
- **A file path read from another file** (`xargs rm < list.txt`) isn't followed.

`crates/core/src/guard.rs` has the tests: every example above, on POSIX, PowerShell and Windows path forms.
