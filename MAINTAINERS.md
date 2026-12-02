# Maintainer guide

Maintainers can push to `main`, merge pull requests, publish releases and see private security reports. That makes us the last line of defense for a **public** repository. Everything in [CONTRIBUTING.md](CONTRIBUTING.md) applies, plus the rules below.

## Before your first commit as a maintainer

1. **Use a private identity.** On GitHub → *Settings → Emails*, turn on **Keep my email addresses private** and **Block command line pushes that expose my email**. In your clone, set `git config user.email` to your noreply address and `git config user.name` to your GitHub username.
2. **Commit in UTC** (`TZ=UTC git commit …`) so commit times don't reveal where you are.
3. **Install the safety hooks and your personal patterns.** In your clone, create `.git/info/safety-patterns` with your own name(s), email(s), usernames and private project names, one regex per line. The file lives inside `.git`, so it's never committed. Then install the `pre-commit` and `pre-push` hooks as described in [docs/PUBLIC_REPO_SAFETY.md](docs/PUBLIC_REPO_SAFETY.md). **Never bypass them** (`--no-verify`).
4. **Turn on 2FA** for GitHub, and for npm and crates.io if you'll publish.

## Every commit and push

Follow the checklists in [docs/PUBLIC_REPO_SAFETY.md](docs/PUBLIC_REPO_SAFETY.md). In short:
- Read your staged diff **and your commit message**.
- No secrets, no personal information, no real agent data or statistics derived from it.
- The hooks must report `clean`.

## Reviewing pull requests from others

- **CI must be green**, including `public-safety`. Still read the whole diff yourself: the scanner can't recognize everything.
- **Be extra careful with changes to:**
  - `.github/workflows/` (CI can access secrets). Never add `pull_request_target` workflows that check out or run PR code.
  - `.devcontainer/`, especially `allowlist.txt` (the firewall) and anything run as root.
  - `scripts/`, `build.rs`, and the package manager settings in `web/pnpm-workspace.yaml` (for example `allowBuilds`, `minimumReleaseAge`).
  - Any **new dependency**: check that it's maintained, its license is allowed (`deny.toml`), why it's needed, and its install scripts.
- **Hostile content:** if the PR touches rendering (UI, exports, terminal output), make sure transcript content can't become markup or escape sequences.
- **Fixtures must be synthetic.** Reject anything that looks copied from a real session (real UUIDs, real paths, real-looking prompts).
- If a PR or issue contains someone's secret or personal data, **edit it out right away**, tell the author to rotate the secret, and treat it as already leaked. GitHub keeps edit history; GitHub Support can purge it.

## If something sensitive reaches the public repository

1. **Assume it's compromised.** Rotate or revoke any secret immediately. Deleting a file doesn't un-publish it.
2. Remove it from the current tree in a normal commit.
3. If it must leave the history: coordinate with the other maintainers first, rewrite history (`git filter-repo`), force-push once, and ask GitHub Support to clear cached views. Everyone must re-clone.
4. Record what happened (without repeating the sensitive data) and how to prevent it.

**Never force-push `main` otherwise**, and never rewrite published history for convenience.

## Secrets and tokens

- Secrets live only in GitHub → *Settings → Secrets and variables → Actions*, never in the repo, issues, logs or chat.
- Use **fine-grained, least-privilege, expiring** tokens, scoped to a single repository or package. Prefer trusted publishing (OIDC) over long-lived registry tokens.
- AI coding agents never receive registry tokens. A read-only `gh` token for reading CI inside the dev container is fine (see [docs/MAINTAINER_TODO.md](docs/MAINTAINER_TODO.md)).

## Releases

Only maintainers publish. The full procedure (accounts, secrets, tagging, verification) is in [docs/MAINTAINER_TODO.md](docs/MAINTAINER_TODO.md). Each release needs green CI on `main`, an updated `CHANGELOG.md` and README, and a clean `scripts/check-public-safety.sh --history` before the tag is pushed.

## Security reports

Reports arrive privately through GitHub's *private vulnerability reporting* ([SECURITY.md](SECURITY.md)).
- Acknowledge within 7 days.
- Fix in a private fork or a draft security advisory.
- Agree on a disclosure date with the reporter, publish the advisory with the release, and credit the reporter if they want.
- Never discuss unfixed vulnerabilities in public issues or pull requests.

## Dependency updates

Dependabot opens weekly PRs, with a 3-day cooldown that matches pnpm's `minimumReleaseAge`. Review them like any other PR. Major `@types/node` bumps are ignored on purpose: the project targets Node 24 (DECISIONS #59).

## AI coding agents

Agents working in this repository follow [CLAUDE.md](CLAUDE.md): they work in the dev container, follow the same safety rules and hooks, never publish, push tags or handle tokens, and record decisions in `DECISIONS.md`. Review agent-written commits exactly like human ones.
