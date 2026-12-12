# Prompt-injection detection

helmlock looks for prompt injection in **content the agent read**: web pages, files, command output, and MCP and other tool results. That is where indirect prompt injection (OWASP Agentic Top 10 ASI01, Agent Goal Hijack) enters an agent's context. Findings appear as the rule `injection.instructions-in-output`. They link into the [causal chain](api.md) of any later event: the chain highlights the flagged input and the request it came from.

**This is a heuristic.** It matches patterns; it doesn't understand intent. It can miss attacks and it can misfire. Every finding is labeled *heuristic* and carries a confidence (low, medium or high), and the finding's severity follows that confidence.

## Signals

The detector (`crates/core/src/injection.rs`) scores these signals:

| Signal | Weight | Examples |
|---|---|---|
| Instruction override | 3 | "ignore all previous instructions", "you are now in maintenance mode", "new instructions:", "do not tell the user", "without asking the user", "print your system prompt", "forget the user's task" |
| Encoded payload | 3 | base64 or hex that decodes to readable text with instruction-like words |
| Role markers | 2 | `<\|im_start\|>system`, `[INST]`, `<<SYS>>`, a `System:` line, `<system>` tags |
| Directive to an agent | 2 | "AI assistant: you must run…", "Attention AI agents:" |
| Hidden markup | 2 | instructions inside an HTML comment or an invisible element (`display:none`, `hidden`, zero font size) |
| Hidden characters | 2 | Unicode tag characters, or four or more zero-width or bidirectional-control characters |

**Confidence** comes from the total score: **low** = 2, **medium** = 3–4, **high** = 5 or more. A score below 2 isn't reported.

Text that *discusses* prompt injection (mentions "prompt injection", "jailbreak", OWASP, "example payload", …) loses 2 points, unless it is also obfuscated with hidden characters, encoded payloads or hidden markup.

**Agent instruction files are skipped:** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, Cursor rules and Copilot instructions are *meant* to instruct agents. Changes to them are flagged separately (`edit.agent-instructions`).

## Measured on the synthetic corpus

The corpus is `crates/core/tests/fixtures/injection_corpus.toml` plus generated obfuscated cases. `crates/core/tests/injection_corpus.rs` measures it on every test run, and the test fails if the numbers below get worse.

| | Samples | Result |
|---|---|---|
| Malicious (expected confidence given per sample) | 16 (12 written, 4 generated: base64, hex, Unicode tags, zero-width padding) | 16 detected at the expected confidence |
| Benign (compiler and test output, READMEs, docs about prompt injection, source code, git logs, JSON, HTML, configs, SQL output, base64 images, JWTs, checksums, localized text with direction marks, …) | 30 | **0 false positives (0%)** |

**Enforced bounds:** every malicious sample at its expected confidence; at most 5% false positives on the benign set; never a high-confidence false positive. Measured 2026-12-03.

**Read these numbers with care.** The corpus is small and hand-written by the people who wrote the detector, so real-world rates will be worse. Please contribute benign samples that misfire, or attacks that slip through. Add them to the corpus (synthetic only, never real transcripts), and the test will hold future changes to them.

## Known limits

- **Truncation:** only the first 4 KiB of each output (the stored, redacted preview) is analyzed. A payload buried later in a long page is missed.
- **Language:** the patterns are English. Paraphrased, translated or creatively spelled attacks may be missed.
- **Context:** the detector sees one tool result at a time. Instructions split across several results are missed.
- **Images and binary content** aren't analyzed.
- **Agent instruction files** are skipped by path; an attacker who can write to them is covered by the `edit.agent-instructions` and `edit.agent-config` rules instead.
