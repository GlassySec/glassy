# Contributing to glassbox

Thanks for helping! glassbox is a local-first flight recorder for AI coding agents, and this repository is **public**. Please read the rules below before your first pull request; they protect you, the project and its users.

## The three rules

1. **Never commit secrets.** No API keys, tokens, passwords, private keys, `.env` files, databases or signing keys, not even "test" keys that look real. Tests that need a secret-shaped string build it at runtime (for example `concat!("AKIA", "ABCDEFGHIJKLMNOP")`), so no scanner or attacker finds a literal.
2. **Never commit personal information.** Real names, personal email addresses, usernames, home-directory paths (`/Users/<name>`, `C:\Users\<name>`), machine names or locations don't belong in code, docs, fixtures, test names, screenshots, logs or commit messages. Use placeholders: `<you>`, `/path/to/…`, `/tmp/demo`, `example.com` / `.test` domains.
3. **Never commit real agent data.** That means no real transcripts or anything copied from your `~/.claude` folder, and also no *facts* derived from them (counts, sizes, timings, project names, session ids). Test fixtures are synthetic: hand-written or generated in the test, with ids like `sess-normal` rather than real UUIDs.

A CI job (`public-safety`) scans every pull request for secret formats, email addresses, home paths, UUIDs and forbidden files, and fails if it finds any. It's a safety net, not a substitute for reading your own diff.

**Found a security problem?** Don't open an issue or pull request; follow [SECURITY.md](SECURITY.md).

**Filing an issue?** Never paste transcripts, prompts, command output or logs without removing secrets and personal details first. Remember that issues are public.

## Protect your own identity (recommended)

Your git name, email and commit timezone become public with your commits. If you'd rather not publish them:
- On GitHub → *Settings → Emails*, turn on **Keep my email addresses private** and **Block command line pushes that expose my email**.
- In your clone, run `git config user.email "<id>+<username>@users.noreply.github.com"` (your noreply address is shown on that page).
- Commit with `TZ=UTC git commit …` to avoid revealing your timezone.

## Development setup

The easiest route is the **dev container** (Docker or GitHub Codespaces). It has pinned Rust, Node 24 and pnpm, and an outbound firewall. See [docs/dev-environment.md](docs/dev-environment.md).

Native setup also works: Rust stable (1.89 or newer), Node.js 24, and pnpm (`corepack enable pnpm`). The web package manager is **pnpm**, never npm.

```bash
pnpm -C web install --frozen-lockfile
pnpm -C web build                       # the UI is embedded into the binary
cargo run -p glassbox-agent -- up --no-open --port 7777
```

## Before you open a pull request

Run all checks. CI runs the same ones on Linux, macOS and Windows:

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test
```

Optionally, install the safety hooks in your clone. They run the same scan locally before each commit and push. See *How it is enforced* in [docs/PUBLIC_REPO_SAFETY.md](docs/PUBLIC_REPO_SAFETY.md).

## How we build things

- **Transcript content is hostile.** Never render it as HTML: lint bans `dangerouslySetInnerHTML` and `innerHTML`. Escape it in terminals, keep it inert in exports, and add an XSS or escape test when you touch rendering.
- **No new dependencies without a reason.** Say in the PR what it's for and why the standard library, an existing dependency or a few lines of code won't do. Lasting choices get an entry in [DECISIONS.md](DECISIONS.md), which is append-only.
- **Keep docs true.** If behavior, commands or flags change, update `README.md` (and `docs/api.md` or `docs/event-schema.md` if relevant) in the same PR.
- **Tests:** synthetic fixtures only. Snapshot tests use `insta`: run with `INSTA_UPDATE=always`, then **review the snapshot diff** before committing.
- **Dev-only switches** (like `GLASSBOX_IN_CONTAINER`) must never be read by product code; CI checks this.
- **Small, focused pull requests** with a clear description are much easier to review.

AI coding agents working in this repository follow [CLAUDE.md](CLAUDE.md), which includes all of the above.

## License

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE), the project's license.

**Sign your commits off (DCO).** Add `Signed-off-by: Your Name <your-noreply-address>` to each commit (`git commit -s` does it) to certify the [Developer Certificate of Origin](https://developercertificate.org/): you wrote the change or have the right to submit it under the project's license. Use the same private identity as for your commits (see above).
