# Maintainer to-do: everything needed to finalize and release glassbox

This is the list of things **only the maintainers can do**: accounts, tokens, repository settings, releases. The coding agent never publishes, never creates tags or releases, and never handles your tokens (`CLAUDE.md` rule 4). Where the agent has a part, it says so.

Work top to bottom. Tick items off in this file (or in an issue) as you go.

Who does what: **You** = a maintainer, in a browser or a terminal on your machine. **Agent** = ask the coding agent in the dev container.

---

## 1. Now: housekeeping (about 15 minutes)

- [ ] **Close Dependabot PR #1** (`@types/node` 24 → 26). **You.** Don't merge it: the project targets Node 24 (DECISIONS #59). On the PR page, comment `@dependabot ignore this major version`, or just close it.
- [ ] **Restore GitHub Actions minutes.** **You.** Since 2026-12-04 02:51 UTC, every CI job fails in about a second with no runner and no logs. That's how GitHub behaves when a private repo's Actions minutes or spending limit run out (macOS bills at 10x, Windows at 2x).
  1. Check *github.com → Settings → Billing and licensing* (Actions usage and budgets). The agent's read-only token can't see billing.
  2. Fix it one of three ways: wait for the monthly reset, raise the Actions budget, or make the repo public (Actions are free for public repos).
  3. Re-run the latest run on `main`.
- [ ] **Check that CI is green.** **You** (or the agent, once step 3 is done). GitHub → *Actions* → the latest run on `main`. Every job should be green: Web, Rust (Linux, macOS, Windows), End-to-end (Playwright), Supply chain, Guard. If something is red, give the agent the job name, or set up step 3 so it can read the logs itself.
- [ ] **Give the agent read access to CI** (recommended). **You**, in order:
  1. Copy `.devcontainer/local.env.example` to `.devcontainer/local.env` and set `GLASSBOX_HOST_CLAUDE_PROJECTS` to your Claude Code `projects` folder as WSL sees it (for example `/mnt/c/Users/<you>/.claude/projects`). Otherwise the rebuilt container won't see your transcripts.
  2. VS Code → **Dev Containers: Rebuild Container**. This installs the GitHub CLI and switches the container to the new `GLASSBOX_*` variable names.
  3. On GitHub → *Settings → Developer settings → Fine-grained tokens* → *Generate new token*:
     - Repository access: **only this repository**.
     - Permissions: **Actions: Read**, **Contents: Read**, and **Pull requests: Read and write** (only if you want the agent to handle Dependabot PRs).
     - Expiration: 30–90 days.
  4. In a terminal **inside the container**, run `gh auth login` → GitHub.com → *Paste an authentication token*. Never paste the token into the chat. The token disappears when the container is rebuilt, and `gh auth logout` removes it at any time.
- [ ] **Optional:** let the agent compile-check Windows-only code. **You.** Add `static.rust-lang.org` to `.devcontainer/allowlist.txt` and rebuild.
- [ ] **Remove the `lucide-react@1.84.0` release-age exemption** once that version is more than 3 days old (DECISIONS #31). **Agent.** Just ask.

## 2. Decisions only you can make

- [x] **V1 plan approved;** Phase A is done.
- [x] **Phase B decisions** made 2026-12-04: Apache-2.0, raw records never sync, own+project visibility, Postgres + SQLite (DECISIONS #104).
- [ ] **Confirm the name.** The package is `glassbox-agent` and the command is `glassbox` (DECISIONS #82). If it changes again, tell the agent; `docs/RENAMING.md` describes how.
- [x] **Copyright holder:** "The glassbox authors" (`LICENSE` and `NOTICE` are in place). Change it only if you want a company name there later.
- [x] **Security reports:** `SECURITY.md` points reporters to GitHub's private vulnerability reporting. **You still have to switch that on** (section 3).
- [x] **OWASP and SOC 2 ids** on the risk rules: verified against the official sources on 2026-12-03 (`docs/controls.md`).
- [ ] **macOS and Windows code signing:** sign, or ship unsigned for the first release? Unsigned binaries work, but macOS Gatekeeper and Windows SmartScreen show warnings. Signing needs an Apple Developer account (about $99/year) and a Windows code-signing certificate. Unsigned is fine for an early release; the npm and Homebrew installs mostly avoid the prompts.

## 3. GitHub repository settings (You)

- [x] **Rename the repository**: done, it's `momo774/glassbox-agent`. In any **other** clone you have (for example in WSL outside the container), run `git remote set-url origin https://github.com/momo774/glassbox-agent.git`. Old URLs keep working via GitHub's redirect.
- [ ] **Make the repository public** (when you're ready). First ask the **agent** to run `scripts/check-public-safety.sh --history` one more time and review the result. Everything already in history becomes public.
- [ ] *Settings → Code security*:
  - [ ] Private vulnerability reporting: **Enable**. Required: `SECURITY.md` and the issue form send reporters there.
  - [ ] Dependabot alerts and security updates: **Enable**.
  - [ ] Secret scanning and **push protection**: **Enable** (free for public repos).
- [ ] *Settings → Branches*: optionally protect `main` (require the CI checks to pass). Note: the agent currently pushes straight to `main`. If you require pull requests, tell it to open PRs instead.
- [ ] **New maintainers:** when someone joins, point them to `MAINTAINERS.md` and `CONTRIBUTING.md`. Before their first commit they set up a private email, UTC commits, the safety hooks and their own `.git/info/safety-patterns`. Give them the smallest role that works (Write, not Admin).
- [ ] *About* (repo home page): a description ("Security and audit for AI coding agents: prove what they did, flag what matters, explain why it happened"), topics (`claude-code`, `ai-agents`, `observability`, `security`, `rust`), and later a social preview image.

## 4. Registry accounts (You, once)

Names were checked on 2026-12-03 and were **free**: `glassbox-agent` (crates.io and npm), and `glassbox-core`, `glassbox-ingest`, `glassbox-store` and `glassbox-server` (crates.io). **They aren't reserved until you publish**, so someone else could take them first.

- [ ] **npm**
  1. Create an account at npmjs.com and verify the email.
  2. *Account → Two-factor authentication*: **Enable for authorization and writes**.
  3. For the first release, create a *granular access token* (Read and write, limited to the `glassbox-agent` package, short expiry) and store it as the GitHub secret `NPM_TOKEN` (section 5). Later, switch to **trusted publishing** from GitHub Actions, which needs no long-lived token.
- [ ] **crates.io**
  1. Log in at crates.io with GitHub, then *Account settings* → **verify your email** (publishing requires it).
  2. `cargo install glassbox-agent` needs **all five crates** on crates.io (the CLI depends on `glassbox-core`, `-ingest`, `-store` and `-server`). Either publish all five (section 5), or skip crates.io for the first release and rely on binaries, npm and Homebrew. **Decide which.**
  3. If publishing: *Account → API tokens* → a token with scopes `publish-new` and `publish-update`, limited to those five crate names. Store it as the GitHub secret `CARGO_REGISTRY_TOKEN`, or use crates.io trusted publishing.
- [ ] **Homebrew** (optional): create an empty public repo `momo774/homebrew-tap`. The release workflow will put the formula there, and users run `brew install momo774/tap/glassbox`. Create a fine-grained token with **Contents: Read and write on that repo only** and store it as the secret `HOMEBREW_TAP_TOKEN`.

## 5. The first release (v0.2.0)

**The agent prepares; you press the button.**

1. **Agent (milestone M9):**
   - Already done: `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `MAINTAINERS.md`, `CHANGELOG.md`, issue and PR templates, and the `public-safety` CI check.
   - done: cargo-dist configuration (release binaries for macOS, Linux and Windows, the npm installer `glassbox-agent`, the Homebrew formula `glassbox`), fuzz targets, the performance check;
   - done: `glassbox demo`, `purge`, `docs/architecture.md`;
   - done: V1 Phase A (security overview, causal chains, injection detection, secret tracking, inventory, Codex/Gemini/Cursor, OTLP receiver); the version is `0.2.0` and `CHANGELOG.md` has the release-notes draft;

   The agent **doesn't** push the tag.
2. **You:** add repository secrets under *Settings → Secrets and variables → Actions*: `NPM_TOKEN`, plus `CARGO_REGISTRY_TOKEN` and `HOMEBREW_TAP_TOKEN` if you use them.
3. **You:** do a dry run first. Ask the agent to run `dist plan` (it shows exactly what will be built and published), and review it. Create the empty public repo `momo774/homebrew-tap` first, or remove `homebrew` from `publish-jobs` in `dist-workspace.toml`; otherwise the Homebrew job fails.
4. **You:** release. In a terminal on your machine (WSL), in your clone, on an up-to-date `main` with green CI:
   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```
   The release workflow builds the binaries, creates the GitHub Release, publishes the npm installer and updates the Homebrew tap. Watch it under *Actions*.
5. **You** (only if publishing to crates.io, and only if the workflow doesn't do it): from your clone, `cargo login` (paste the token, then revoke it afterwards), then publish in dependency order:
   ```bash
   cargo publish -p glassbox-core
   cargo publish -p glassbox-ingest
   cargo publish -p glassbox-store
   cargo publish -p glassbox-server
   cargo publish -p glassbox-agent
   ```
   Note: `cargo publish` uploads what's in the crate directories. `glassbox-server` embeds the web UI at build time, so the agent will make sure the published crate includes the built UI (M9).
6. **You:** verify on a clean machine or in a VM:
   - `npx glassbox-agent`;
   - `brew install momo774/tap/glassbox`;
   - the Windows and macOS installers from the GitHub Release;
   - (if published) `cargo install glassbox-agent`.

   Run `glassbox`, open a session, run `glassbox verify`.
7. **You:** announce it. **Agent:** README badges, a GIF from `glassbox demo`, and the CHANGELOG.

## 6. After the release

- [ ] Revoke or rotate the tokens you used, and move npm and crates.io to **trusted publishing** (GitHub OIDC) so no long-lived tokens remain.
- [ ] Keep up with Dependabot PRs (the 3-day cooldown is already configured) and security reports.
- [ ] Each future release: the agent bumps the version and updates CHANGELOG/README; you push the tag.

---

*Last updated: 2026-12-03. The agent keeps this file current as milestones land; if something here is outdated, ask it to refresh the list.*
