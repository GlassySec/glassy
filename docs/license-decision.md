# License decision for the team server: Apache-2.0 vs AGPL-3.0

_Status: **decided 2026-12-04: Apache-2.0 for everything** (DECISIONS #104). This is a trade-off summary, not legal advice._

## Context

- Everything is Apache-2.0 today: the local tool and every crate.
- V1 adds `helmlock server`, a self-hostable team server in the **same binary and codebase**.
- The model is "free and unlimited for individuals and teams". Possible future enterprise features (SSO, SCIM, report packs, a witness service, a hosted cloud) are explicitly out of scope for V1.

## The options

| | **Apache-2.0 for everything** (status quo) | **AGPL-3.0 for the server**, Apache-2.0 for the rest |
|---|---|---|
| What it allows | Anyone can use, modify, embed and host it, including as a closed-source paid service, with no obligation to share changes | Anyone can use and modify it, but whoever runs a modified server for users over a network must offer those users the modified source |
| Protection against a cloud provider or competitor hosting it as a closed product | None | Strong: they would have to publish their changes |
| Adoption by companies | Easiest. Apache-2.0 is on nearly every company's allowlist | Many companies ban AGPL by policy, even for internal self-hosting. That hurts exactly the "teams self-host it" goal |
| Contributions | Simple: inbound = outbound under Apache-2.0 | Fine, but to sell commercial licenses later you need a CLA or copyright assignment, which some contributors refuse |
| Future enterprise or dual licensing | Possible via an "open core" (closed enterprise add-ons), but anyone can also build their own | Natural fit: sell commercial licenses to companies that can't accept AGPL |
| Complexity in this repo | One license | Two licenses in one workspace and one binary. Server code must stay in separate crates, the shipped binary includes AGPL code (so the combined binary is effectively AGPL), and every crate needs clear headers |
| Trust signal for a security tool | Very permissive and easy to audit | Also open and auditable; signals "won't be closed off" |
| Similar projects | Apache-2.0/MIT: OpenTelemetry, Langfuse (MIT core) | AGPL: Grafana, Loki, Mattermost (server), Plausible |

## What matters most for helmlock

1. **The goal is adoption by teams that self-host.** AGPL's main cost lands exactly there: legal reviews and AGPL bans in companies.
2. **The single binary.** With an AGPL server, the `helmlock` binary everyone installs (including local-only users) contains AGPL code unless the server is a separate binary. A separate binary (`helmlock-server`) would avoid that, but it contradicts "same binary".
3. **The hosted-cloud risk is real but not immediate.** A big provider hosting helmlock-as-a-service is a concern for later. A license can be tightened for *future* versions (with a CLA, or because only the original authors hold copyright). It can't be loosened retroactively in a way that undoes the protection, and it can't be tightened retroactively for code already released.

## Recommendation (for discussion)

**Keep Apache-2.0 for everything in V1.** It fits "free, self-hostable, adopted by teams", keeps one simple license and one binary, and avoids AGPL bans.

- Add a lightweight **contributor agreement (DCO sign-off)** now, so future licensing options stay open.
- Revisit if a hosted competitor appears.

If protection against closed hosted forks matters more to you than friction-free adoption, choose **AGPL-3.0 for the server crates**, ship the server as a **separate binary**, and add a **CLA** before outside contributions arrive.

## Decision

- [x] Apache-2.0 for everything (with DCO)
- [ ] AGPL-3.0 for the server (separate binary, CLA)
- [ ] Other:

_Decided by:_ the maintainer _Date:_ 2026-12-04
