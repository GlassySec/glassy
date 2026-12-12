# Maintainer to-do: everything needed to finalize and release helmlock

This is the list of things **only the maintainers can do**: accounts, tokens, repository settings, releases. The coding agent never publishes, never creates tags or releases, and never handles your tokens (`CLAUDE.md` rule 4). Where the agent has a part, it says so.

Work top to bottom. Tick items off in this file (or in an issue) as you go.

Who does what: **You** = a maintainer, in a browser or a terminal on your machine. **Agent** = ask the coding agent in the dev container.

---

## 1. Now: housekeeping (about 15 minutes)

- [x] Done: closed Dependabot PR #1, made the repo public (CI runs again, free), gave the agent read access to CI. CI is green on all three OSes.
- [ ] **Optional:** let the agent compile-check Windows-only code. **You.** Add `static.rust-lang.org` to `.devcontainer/allowlist.txt` and rebuild.
- [ ] **Remove the `lucide-react@1.84.0` release-age exemption** once that version is more than 3 days old (DECISIONS #31). **Agent.** Just ask.

## 1b. The helmlock name: domain, addresses and accounts (You)

The code and docs already use these names (DECISIONS #173). None of them cost anything to keep pointing at until you're ready, but some links and addresses don't work yet.

- [ ] **Email addresses** (free, no mailboxes needed). `SECURITY.md` and the issue templates mention **security@helmlock.dev** and **support@helmlock.dev**. Until they exist, mail to them bounces. Security reports still have GitHub's private reporting, which `SECURITY.md` lists first. The cheapest setup is **email forwarding** to an inbox you already have: most registrars include it, and Cloudflare Email Routing is free if the domain's DNS is there. Send a test mail to each address. **If you'd rather not set them up before the release, ask the agent to take them out** (SECURITY.md, `.github/ISSUE_TEMPLATE/config.yml`, `docs/RENAMING.md`).
- [ ] **helmlock.dev:** make sure the domain is registered to you and set to auto-renew. README, `Cargo.toml` (homepage, documentation), the issue templates and the Docker image labels link to https://helmlock.dev and https://helmlock.dev/docs, which show nothing until a site is up. A one-page site that links to the GitHub README is enough for now.
- [ ] **GitHub organization `helmlock`** (free): create it. Then transfer the repository (section 3) and create `helmlock/homebrew-tap` (section 4) under it. The container image will be `ghcr.io/helmlock/helmlock`, published from that organization.
- [ ] **npm organization `helmlock`** (free for public packages). It reserves the `@helmlock` scope for the per-platform packages. Also check that `create-helmlock` is free; it is reserved for the onboarding package, built later.

## 2. Decisions only you can make

- [x] **V1 plan approved;** Phase A is done.
- [x] **Phase B decisions** made 2026-12-04: Apache-2.0, raw records never sync, own+project visibility, Postgres + SQLite (DECISIONS #104).
- [x] **Phase C plan (enforcement, approvals, SIEM) approved** 2026-12-07, with every recommended decision adopted (DECISIONS #137, `docs/plan-phase-c.md`). To change one, tell the agent before the milestone that depends on it starts.
- [x] **Merged the `docs/phase-c-plan` branch** into `main` (2026-12-08). The remote branch can be deleted on GitHub (Branches page); it is fully contained in `main`.
- [ ] **Re-run `helmlock setup claude-code` after upgrading** (anyone using the hook): Phase C makes the `PreToolUse` hook synchronous so policy can act before a tool runs; older installs keep the asynchronous one until setup runs again. Running `helmlock install` (or `setup`) once also starts watching the hooks for removal and tracking enforcement gaps; `helmlock doctor` says when an install predates that.
- [ ] **Confirm the Codex, Cursor, Gemini CLI and Copilot CLI hook formats (You, about 10 minutes per agent you use).** On your machine, in a scratch folder:
  1. Run `helmlock install`. For Codex, approve the helmlock hook in Codex's `/hooks` screen; for Gemini CLI, restart it and trust the folder; for Copilot CLI, restart it (and try an MCP tool: its MCP coverage is unverified).
  2. Ask the agent to do a few things: run `ls`, read a file, edit a file.
  3. Run `helmlock hook-fields`, which prints field names only, never values, and paste the output to the agent.
  4. Optional: put `[decisions]` `"secret-read.ssh" = "block"` in `rules.toml` (in the data directory), ask the agent to read `~/.ssh/id_rsa`, and report whether it was stopped.

  Never share raw spool files: they can contain personal data (Cursor's include your email address).
- [ ] **One manual run against each real SIEM (You, C7b is built):** for each of Splunk HEC, Elastic, Datadog, Microsoft Sentinel (deploy `content/sentinel/helmlock-dcr.json` first) and a syslog collector over TLS, add a sink to `sinks.toml` (docs/siem.md), run `helmlock sinks test <id>`, then `helmlock sinks flush`, and confirm the events arrive. Note anything that differs, without sharing any event content.
- [ ] **Generate the SIEM queries from the Sigma rules (You, C7c):** pin `content/sigma/requirements.txt` to exact versions with hashes (`pip-compile --generate-hashes`; it needs PyPI, which the dev container's firewall blocks), switch the workflow to `pip install --require-hashes`, run **Actions → Content → Run workflow**, review the artifact, and commit it under `content/generated/`.
- [ ] **Ship `helmlock-verify` in releases (You, C9):** set `[package.metadata.dist] dist = true` in `crates/verify/Cargo.toml`, regenerate the release workflow with `dist init` (or `dist generate`), and check `dist plan` lists `helmlock-verify` for every target. Then attach `crates/verify/verify.html` to each release.
- [ ] **Confirm the managed-install paths on real machines (You, C8b, before any fleet rollout):** in a macOS, Windows and Linux VM, run `sudo helmlock install --managed --org <org> --policy-key <key> --lock` (docs/managed-install.md), then start each agent you use and check its hooks run (Claude Code: `/hooks` shows the managed entries; Codex: `/hooks`; Cursor, Gemini CLI, Copilot CLI: a blocked `cat ~/.ssh/id_rsa` with the org policy at `block`). Report which paths an agent ignored. The paths follow the agents' docs, but the drop-in directory and enterprise hooks file were not verified against running agents.
- [ ] **Installer packages for MDM (You, optional):** pkg and MSI builds from the release workflow (cargo-dist can build an MSI; a signed pkg needs an Apple Developer ID). Until then, deploy the binary with your MDM and run the sample script in `docs/mdm/`.
- [ ] **Optional (You):** an IANA private enterprise number and Microsoft's ASIM vendor registration (D15).
- [ ] **Confirm the name.** The package and the command are `helmlock` (DECISIONS #173). Check that `helmlock` is free on crates.io and npm, and that `create-helmlock` and the `@helmlock` scope are free on npm, right before publishing (`docs/RENAMING.md`). If it changes again, tell the agent; `docs/RENAMING.md` describes how.
- [x] **Copyright holder:** "The helmlock authors" (`LICENSE` and `NOTICE` are in place). Change it only if you want a company name there later.
- [x] **Security reports:** `SECURITY.md` points reporters to GitHub's private vulnerability reporting. **You still have to switch that on** (section 3).
- [x] **OWASP and SOC 2 ids** on the risk rules: verified against the official sources on 2026-12-03 (`docs/controls.md`).
- [ ] **macOS and Windows code signing:** sign, or ship unsigned for the first release? Unsigned binaries work, but macOS Gatekeeper and Windows SmartScreen show warnings. Signing needs an Apple Developer account (about $99/year) and a Windows code-signing certificate. Unsigned is fine for an early release; the npm and Homebrew installs mostly avoid the prompts.

## 3. GitHub repository settings (You)

- [ ] **Move the repository to `github.com/helmlock/helmlock` (You):** create the `helmlock` organization on GitHub and transfer the repository to it as `helmlock` (Settings → Transfer). GitHub redirects the old URLs. Then, in this clone and any other (for example in WSL outside the container), run `git remote set-url origin https://github.com/helmlock/helmlock.git`. Until then the code already points at the new URL, and this clone still pushes to the old one.
- [x] **The repository is public.** Keep running `scripts/check-public-safety.sh --history` before pushes (the pre-push hook does).
- [ ] *Settings → Code security*:
  - [ ] Private vulnerability reporting: **Enable**. Required: `SECURITY.md` and the issue form send reporters there.
  - [ ] Dependabot alerts and security updates: **Enable**.
  - [ ] Secret scanning and **push protection**: **Enable** (free for public repos).
- [ ] *Settings → Branches*: optionally protect `main` (require the CI checks to pass). Note: the agent currently pushes straight to `main`. If you require pull requests, tell it to open PRs instead.
- [ ] **New maintainers:** when someone joins, point them to `MAINTAINERS.md` and `CONTRIBUTING.md`. Before their first commit they set up a private email, UTC commits, the safety hooks and their own `.git/info/safety-patterns`. Give them the smallest role that works (Write, not Admin).
- [ ] *About* (repo home page): a description ("Security and audit for AI coding agents: prove what they did, flag what matters, explain why it happened"), topics (`claude-code`, `ai-agents`, `observability`, `security`, `rust`), and later a social preview image.

## 4. Registry accounts (You, once)

**The helmlock names haven't been checked yet** (the earlier check, on 2026-12-03, was for the previous name). Check `helmlock` on crates.io and npm, `create-helmlock` and the `@helmlock` scope on npm, and `helmlock-core`, `-ingest`, `-store`, `-hooks`, `-server` and `-verify` on crates.io. **They aren't reserved until you publish**, so someone else could take them first.

- [ ] **npm**
  1. Create an account at npmjs.com and verify the email.
  2. *Account → Two-factor authentication*: **Enable for authorization and writes**.
  3. For the first release, create a *granular access token* (Read and write, limited to the `helmlock` package, short expiry) and store it as the GitHub secret `NPM_TOKEN` (section 5). Later, switch to **trusted publishing** from GitHub Actions, which needs no long-lived token.
- [ ] **crates.io**
  1. Log in at crates.io with GitHub, then *Account settings* → **verify your email** (publishing requires it).
  2. `cargo install helmlock` needs **all six crates** on crates.io (the CLI depends on `helmlock-core`, `-ingest`, `-store`, `-server` and `-hooks`). Either publish all six (section 5), or skip crates.io for the first release and rely on binaries, npm and Homebrew. **Decide which.**
  3. If publishing: *Account → API tokens* → a token with scopes `publish-new` and `publish-update`, limited to those six crate names. Store it as the GitHub secret `CARGO_REGISTRY_TOKEN`, or use crates.io trusted publishing.
- [ ] **Homebrew** (optional): create an empty public repo `helmlock/homebrew-tap`. The release workflow will put the formula there, and users run `brew install helmlock/tap/helmlock`. Create a fine-grained token with **Contents: Read and write on that repo only** and store it as the secret `HOMEBREW_TAP_TOKEN`.

## 5. The first release (v0.2.0)

**The agent prepares; you press the button.**

1. **Agent (milestone M9):**
   - Already done: `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `MAINTAINERS.md`, `CHANGELOG.md`, issue and PR templates, and the `public-safety` CI check.
   - done: cargo-dist configuration (release binaries for macOS, Linux and Windows, the npm installer `helmlock`, the Homebrew formula `helmlock`), fuzz targets, the performance check;
   - done: `helmlock demo`, `purge`, `docs/architecture.md`;
   - done: V1 Phase A (security overview, causal chains, injection detection, secret tracking, inventory, Codex/Gemini/Cursor, OTLP receiver); the version is `0.2.0` and `CHANGELOG.md` has the release-notes draft;

   The agent **doesn't** push the tag.
2. **You:** add repository secrets under *Settings → Secrets and variables → Actions*: `NPM_TOKEN`, plus `CARGO_REGISTRY_TOKEN` and `HOMEBREW_TAP_TOKEN` if you use them.
3. **You:** do a dry run first. Ask the agent to run `dist plan` (it shows exactly what will be built and published), and review it. Create the empty public repo `helmlock/homebrew-tap` first, or remove `homebrew` from `publish-jobs` in `dist-workspace.toml`; otherwise the Homebrew job fails.
4. **You:** release. In a terminal on your machine (WSL), in your clone, on an up-to-date `main` with green CI:
   ```bash
   git tag v0.2.0
   git push origin v0.2.0
   ```
   The release workflow builds the binaries, creates the GitHub Release, publishes the npm installer and updates the Homebrew tap. Watch it under *Actions*.
5. **You** (only if publishing to crates.io, and only if the workflow doesn't do it): from your clone, `cargo login` (paste the token, then revoke it afterwards), then publish in dependency order:
   ```bash
   cargo publish -p helmlock-core
   cargo publish -p helmlock-ingest
   cargo publish -p helmlock-store
   cargo publish -p helmlock-server
   cargo publish -p helmlock-hooks
   cargo publish -p helmlock
   ```
   Note: `cargo publish` uploads what's in the crate directories. `helmlock-server` embeds the web UI at build time, so the agent will make sure the published crate includes the built UI (M9).
6. **You:** verify on a clean machine or in a VM:
   - `npx helmlock`;
   - `brew install helmlock/tap/helmlock`;
   - the Windows and macOS installers from the GitHub Release;
   - (if published) `cargo install helmlock`.

   Run `helmlock`, open a session, run `helmlock verify`.
7. **You:** announce it. **Agent:** README badges, a GIF from `helmlock demo`, and the CHANGELOG.

## 6. After the release

- [ ] Revoke or rotate the tokens you used, and move npm and crates.io to **trusted publishing** (GitHub OIDC) so no long-lived tokens remain.
- [ ] Keep up with Dependabot PRs (the 3-day cooldown is already configured) and security reports.
- [ ] Each future release: the agent bumps the version and updates CHANGELOG/README; you push the tag.

---

*Last updated: 2026-12-09. The agent keeps this file current as milestones land; if something here is outdated, ask it to refresh the list.*
