# Phase C definition of done: verification (milestone C10)

Each item of "Definition of done for Phase C" in `docs/plan-phase-c.md`, then each milestone's done-when, with the evidence that checks it. Every test named here runs in CI on every push. Rust runs on Linux, macOS and Windows; the Postgres tests run against a real Postgres 17; the team round trip runs against the real Docker image (`scripts/compose-e2e.sh`).

**Status:**
- **Done:** the item is covered by tests.
- **Done in code, confirmation pending:** tests pass against documented or mocked formats, and one check against the real product is the maintainer's (see "Still open").

## The definition of done

| # | Item | Status | Evidence |
|---|---|---|---|
| 1 | A rule at `block` stops `cat ~/.ssh/id_rsa` before it runs in Claude Code, Codex, Cursor and Gemini CLI, with a clear message. At `observe` the same action is recorded and flagged, and runs. | **Done; real-agent formats for Codex, Cursor and Gemini CLI pending** | Claude Code end to end: `ssh_key_read_is_blocked_at_block_and_flagged_at_observe` (`crates/cli/tests/enforce.rs`). All agents through `glassbox install`: `install_all_agents_and_block_in_each`. Per-agent protocol tests in `crates/hooks/tests/agents.rs`: `codex_blocks_with_exit_2_and_a_reason`, `cursor_permission_hooks_deny_ask_and_always_answer`, `gemini_blocks_with_exit_2_and_guides_only_after_the_tool`, plus Copilot CLI (`copilot_cli_blocks_with_the_claude_protocol_and_is_replayed`). Message and guidance: `block_denies_with_message_and_guidance_and_leaves_a_receipt`. Observe: `observe_by_default_changes_nothing`. |
| 2 | An `ask` rule prompts natively in Claude Code, and through the glassbox UI for an agent without a native prompt (Codex). The approval shows the causal "why"; grant scopes work; timeouts deny; every answer is in the ledger. | Done | Native: `native_prompt_outcomes_are_inferred_and_ask_via_glassbox_skips_the_prompt`, `ask_warn_and_guide_replies`. Codex through the UI: `list_and_answer_with_every_check` (`crates/server/tests/approvals.rs`) and `web/src/pages/ApprovalsPage.test.tsx` (the "why" and the action shown as text). Scopes, denials and forged answers: `session_grants_denials_forgeries_and_the_pending_cap`. Timeouts: `approved_while_waiting_then_once_is_consumed_and_a_late_answer_lets_the_retry_through`, `nobody_to_ask_denies_at_once_with_how_to_approve`. Ledger: `receipts_are_imported_chained_linked_and_signed`. |
| 3 | The hero provenance rule blocks the demo scenario, and allows the same command without the injection. | Done | `hero_scenario_is_blocked_and_its_lookalikes_are_not` (`crates/hooks/tests/provenance.rs`); `secrets_sent_by_reference_count`. |
| 4 | The agent can't disable glassbox through the documented self-protection cases, Windows forms included. `doctor` detects a removed hook. | Done | `every_agent_is_protected`, `protected_by_default_and_during_a_pause`, `settings_edits_that_keep_the_hooks_pass` (`crates/hooks/tests/protect.rs`). Guard corpus in `crates/core/src/guard.rs`: `powershell_and_cmd_forms`, `path_forms`, `switch_offs_in_json_and_toml`. These run on the Windows runner too. Doctor: `doctor_reports_a_removed_hook_and_fix_restores_it`. Every technique and its outcome is in `docs/bypass-catalog.md`. |
| 5 | The simulator shows, for each built-in rule, what it would have done on the demo history. | Done | `the_simulator_replays_every_finding_of_the_demo` (`crates/cli/src/demo.rs`); hook and simulator agree: `hook_and_simulator_agree_on_pre_tool_decisions`; the UI: `web/src/pages/WhatIf.test.tsx`. |
| 6 | Events reach Splunk HEC, Sentinel, Elastic, Datadog, syslog/CEF, OCSF file, S3 and OTLP (tested against mock receivers, with one documented manual run per real service). Blocked actions are included, and a dead sink adds no latency to hooks. | **Done against mock receivers; manual runs pending** | In `crates/cli/src/sinks.rs`: `splunk_datadog_and_elastic`, `sentinel_gets_a_token_then_ingests` and `the_sentinel_template_matches_the_records`, `syslog_over_tcp_with_octet_counting_and_cef`, `retry_pause_split_and_files` (OCSF file and HTTP, OTLP), `s3_archive_puts_signed_compressed_ocsf_objects`, `webhook_delivers_signed_events_once`. Each checks that blocked decisions arrive. Latency: `a_dead_sink_adds_no_hook_latency`. Payload shapes: `crates/core/src/siem.rs` tests and the JSON Schema test `the_schema_matches_the_struct`. The manual runs are documented in `docs/siem.md`; running them is the maintainer's. |
| 7 | The Sigma rules and SIEM content fire on synthetic events in tests. | **Done for the Sigma rules; generated per-SIEM queries pending** | `every_rule_fires_on_its_positives_and_not_its_negatives` and `correlation_fires` (`crates/core/tests/sigma.rs`), over every rule in `content/sigma/` and its positive and negative fixtures. The pySigma generation workflow (`.github/workflows/content.yml`) needs pinned tools, which is the maintainer's. |
| 8 | p99 hook decision latency is measured and documented. | Done | `docs/enforcement.md`: p99 4.8 ms with the default policy and about 11 ms with every rule blocking on Linux; macOS and Windows from the CI job. The `bench` job in `.github/workflows/ci.yml` runs `bench_hook` on all three OSes and fails over a p99 of 60 ms on two measurements in a row (shared runners are noisy: the same commit has measured 8 to 65 ms on macOS). |
| 9 | `docs/aarm.md`, the enforcement coverage table and the README are updated. Nothing is published. | Done | `every_requirement_has_a_row_and_every_cited_test_exists` (`crates/core/tests/aarm.rs`); `the_doc_matches_the_code` and `every_enforcing_agent_has_coverage` (`crates/hooks/src/coverage.rs`); the README roadmap. No package, tag or release was published. |

## Milestone done-whens

| Milestone | Done when | Evidence |
|---|---|---|
| C1a | `cat ~/.ssh/id_rsa` blocked in Claude Code at `block`, allowed and flagged at `observe`; every decision in the ledger | Items 1 and 2 above; `receipts_are_imported_chained_linked_and_signed`; fail modes: `fail_modes_close_only_when_a_strict_rule_could_apply`; last good policy: `a_broken_rules_file_falls_back_to_the_last_good_policy`; pause: `pause_records_what_would_have_happened`, `policy_test_pause_and_resume`. |
| C1b | The same block in Codex, Cursor and Gemini CLI; golden protocol tests for every agent and decision | `crates/hooks/tests/agents.rs` (every agent, every decision), `install_all_agents_and_block_in_each`, `other_agents_calling_claude_hooks_are_recorded_as_themselves_and_never_enforced`. Formats: see "Still open". |
| C1c | p99 measured and documented on three OSes | Item 8. |
| C4 | Self-protection corpus passes on all three OSes; `doctor` reports a removed hook; a tool call without a receipt is an enforcement gap | Item 4; `calls_the_hook_never_saw_are_gaps` and `nothing_is_a_gap_without_an_install` (`crates/store/tests/gaps.rs`). |
| C2 | Hero scenario blocked; without the injection allowed; to the expected destination allowed; context tampering detected | Item 3; `deleting_the_state_rebuilds_it_and_rewriting_the_spool_is_detected`. |
| C3 | Native ask in Claude Code; out-of-band for Codex through the UI; grants; timeouts deny; forged answers refused; every answer in the ledger | Item 2. |
| C6 | For each built-in rule, the simulator shows what it would have done on the demo history | Item 5; `policy_set_preset_and_simulate`. |
| C7a | Mock receivers pass; a dead sink adds no hook latency | Item 6. |
| C7b | Every destination passes its mock receiver, blocked actions included; one manual run per real service documented | Item 6. |
| C7c | Every Sigma rule fires on its positives and not its negatives in CI | Item 7. |
| C5 | Coverage doc generated and tested; `discover` flags an agent without hooks; Copilot CLI replays and blocks | `the_doc_matches_the_code`; `finds_agents_hooks_and_mcp_servers_in_a_home` (`crates/cli/src/discover.rs`); `copilot_cli_blocks_with_the_claude_protocol_and_is_replayed`; `uninstall_restores_the_backup_only_if_unchanged`. |
| C9 | A bundle verifies offline with both verifiers; tampering is detected; a canary read is critical; `docs/aarm.md` complete | `an_exported_bundle_verifies`, `tampering_is_caught`, `the_committed_fixture_verifies`, `verify_html_csp_pins_its_script` (`crates/verify/tests/bundle.rs`); `web/src/test/evidence-verifier.test.ts` (the `verify.html` script on the same fixture); `reading_or_sending_a_canary_is_critical`, `canaries_and_evidence`; the AARM test. |
| C8a | An org floor can't be loosened locally; exemptions expire; truncation after an anchored head is detected | `the_org_floor_cant_be_loosened_locally` (`crates/core/src/risk.rs`), and end to end through login, sync and the hook in `login_approve_and_logout`. Exemptions: `exemptions_expire_and_stay_in_their_project`, `team_policy_is_signed_and_exemptions_are_granted`. Truncation: `checkpoints_are_anchored_and_truncation_is_detected`, `device_chains_are_verified_per_device` (`crates/store/tests/pg_parity.rs`). |
| C8b | A team approval round trip in the compose e2e; managed install verified on each OS in CI where possible | `scripts/compose-e2e.sh` (CI's Docker job: policy push, the hook waits, `up` forwards, a member is refused, the admin approves, and the action goes through); the same flow in `a_team_approval_round_trip` (`crates/cli/tests/team_approvals.rs`); signature gating: `team_requests_accept_only_answers_signed_by_the_pinned_key`; the page: `web/src/pages/TeamApprovalsPage.test.tsx`; Slack escaping: `approval_messages_escape_agent_text`. Managed: `managed_install_holds_the_floor_and_doctor_checks_it` (`crates/cli/tests/managed.rs`), staged under a temporary system root on all three OSes. |

## Still open

These are the maintainer's, listed in `docs/MAINTAINER_TODO.md`:

- **Real-agent formats** for Codex CLI, Cursor, Gemini CLI and Copilot CLI: one `glassbox hook-fields` run each. The parsers follow each agent's documentation and pass golden tests, but the payloads haven't been captured from the real agents.
- **One manual run per real SIEM** (Splunk HEC, Elastic, Datadog, Sentinel, syslog over TLS).
- **Generated per-SIEM detection queries:** pin the pySigma tools, then run the content workflow.
- **Managed install on real machines:** the paths follow each agent's documentation. A privileged run in a VM per OS would confirm each agent reads them.
- **Release packaging** of `glassbox-verify`, and MDM installer packages (pkg, MSI).

**Deferred by decision, documented:**
- DEFER and MODIFY decisions and intent alignment (`docs/aarm.md`);
- answering approvals inside Slack (D16);
- per-rule approver roles (#153);
- a team UI for policy, exemptions and synced receipts (#152; the CLI covers them);
- Windows ACL checks in `doctor --managed` (#154; the sample Intune script sets the ACLs).
