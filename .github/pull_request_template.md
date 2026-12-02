## What and why

<!-- What does this change do, and why? Link related issues. -->

## Checklist

- [ ] All checks pass locally: `cargo fmt`, `cargo clippy -D warnings`, `cargo test`, `pnpm -C web lint && pnpm -C web typecheck && pnpm -C web test`.
- [ ] **No secrets:** no keys, tokens, passwords or `.env` files, not even fake ones that look real.
- [ ] **No personal information:** no real names, emails, usernames, home paths or machine names, in code, docs, fixtures or commit messages.
- [ ] **No real agent data:** fixtures are synthetic, and there are no transcript excerpts, session ids or statistics from real sessions.
- [ ] Transcript content stays hostile-safe (no HTML rendering, terminal output escaped) if this touches rendering.
- [ ] New dependencies are justified in this description (and in `DECISIONS.md` if lasting).
- [ ] README and docs are updated if behavior or commands changed.

See [CONTRIBUTING.md](../CONTRIBUTING.md). Security problems go to [SECURITY.md](../SECURITY.md), not to a pull request.
