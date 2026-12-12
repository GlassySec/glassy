# Public repository safety

This repository is public. **Read this file before every commit and every push**, whoever makes it (a person or an agent). Every item below applies to every commit, not just releases.

## The rule

Nothing committed may contain:
- **secrets:** keys, tokens, passwords, credentials, signing keys, `.env` files, databases;
- **personal information about the maintainer or anyone else:** real names, personal email addresses, usernames, home-directory paths, machine names, locations or timezones, or the names of other private projects;
- **anything derived from real agent data:** content, file or project names, session ids, and also aggregate facts such as record, session or file counts, sizes, or timings measured on someone's own transcripts.

"Derived" includes commit messages, docs, test names, snapshots, logs and comments. Facts about the *Claude Code format* (key names, record types) are fine. Facts about *someone's usage* are not.

## How it is enforced

1. **Automated check:** `scripts/check-public-safety.sh`.
   - **Staged mode** (default) scans what is staged: file names and every added line. It also **warns** (without blocking) when this clone's author or committer identity has a public email or a non-UTC timezone.
   - **`--history`** scans every commit, message and blob reachable from any ref.
   - It looks for:
     - secret formats (cloud and API keys, private keys, tokens, credentials in URLs);
     - email addresses (only GitHub/Anthropic noreply and `example.*`/`.test` domains are allowed);
     - home-directory paths (macOS, Linux other than the container user `dev`, Windows, WSL, and Claude Code's encoded project dirs);
     - UUIDs, since real session ids are UUIDs (fixtures use ids like `sess-normal`);
     - forbidden files (`.env*`, `local.env`, `*.db`, `*.key`, `*.pem`, `id_*`, credentials, `settings.local.json`) and `.jsonl` outside `crates/ingest/tests/fixtures/`;
     - identity is **not** a finding: a real email or a local timezone on a commit is normal on GitHub, and other people's commits are their business. Only commits made in this clone get the warning above.
2. **Personal identifiers stay local.** **Each maintainer** lists their own names, emails, usernames and private project names in `.git/info/safety-patterns` in their own clone, one regex per line. That file lives inside `.git`, so it is never committed or pushed, and this file never needs to name them. Create it on every clone.
3. **CI:** the `public-safety` job runs `scripts/check-public-safety.sh --range` on every push and pull request. It checks what was added (content, new file names, commit messages) against the public patterns, for everyone. Identity rules aren't checked there: they're for maintainers, and the hooks enforce them.
4. **Hooks:** a local `pre-commit` runs the staged check and `pre-push` runs `--history`. Hooks aren't versioned, so install them on each clone:
   ```bash
   printf '#!/usr/bin/env bash\nexec bash "$(git rev-parse --show-toplevel)/scripts/check-public-safety.sh"\n' > .git/hooks/pre-commit
   printf '#!/usr/bin/env bash\nexec bash "$(git rev-parse --show-toplevel)/scripts/check-public-safety.sh" --history\n' > .git/hooks/pre-push
   chmod +x .git/hooks/pre-commit .git/hooks/pre-push
   ```
   Never bypass them (`--no-verify`, `core.hooksPath`). If the check is wrong, fix the check in its own reviewed commit.

## Checklist for every commit

- [ ] Re-read this file.
- [ ] **Optional:** if you don't want your email or timezone public, commit with your GitHub **noreply** address (`<id>+<username>@users.noreply.github.com`, at github.com/settings/emails) set in this repo's git config, and with `TZ=UTC`. The maintainer's clone does this; the check only warns.
- [ ] `git diff --cached` reviewed **by eye**. The scanner is a safety net, not a substitute.
- [ ] No content, names, paths, ids or statistics derived from real transcripts (`/host-claude`, `~/.claude`) in code, docs, fixtures, snapshots or the **commit message**. Describe real-data checks generically ("a smoke test against a local transcript directory passed").
- [ ] Fixtures and examples are synthetic: placeholder paths (`/tmp/demo`, `<you>`, `/path/to/...`), synthetic ids, `example.com`/`.test` domains.
- [ ] `scripts/check-public-safety.sh` reports `clean`. The hook runs it.
- [ ] Nothing generated is staged (`web/dist`, `target/`, databases, keys).

## Checklist for every push

- [ ] Everything in the commit checklist, for **every** commit being pushed (history, not just the tip).
- [ ] `scripts/check-public-safety.sh --history` reports `clean`. The hook runs it.
- [ ] The user explicitly asked for this push (`CLAUDE.md` rule 4).
- [ ] If something slipped into an **unpushed** commit, rewrite history before pushing. If it was **already pushed**, treat it as published: rotate any secret, tell the maintainer, and rewrite and force-push only with their approval. Rewriting doesn't un-publish content that has already been fetched or cached.

## Known limits

Pattern matching can miss things (a name in an unexpected form, a secret in an unknown format) and can flag harmless text. That is why the by-eye review stays mandatory. Extend the patterns (public ones in the script, personal ones in `.git/info/safety-patterns`) whenever something new comes up.
