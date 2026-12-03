# OpenTelemetry input (OTLP)

While `glassbox` (`up`) runs, it receives OpenTelemetry data on **`http://127.0.0.1:4318`** (OTLP/HTTP, the standard port). It accepts protobuf or JSON at `/v1/traces` and `/v1/logs`; metrics are accepted and ignored. Agents built with SDKs (OpenAI Agents SDK, Claude Agent SDK, LangGraph, anything instrumented with OpenTelemetry GenAI or OpenInference) then show up in the same UI as Claude Code, Codex, Gemini CLI and Cursor, with the same risk rules, controls, secret tracking and causal chains.

- `glassbox up --otlp-port N` uses another port; `--no-otlp` turns the receiver off.
- If the port is taken (another collector), glassbox says so and keeps running without it.

## Sending data

- **An SDK agent:** point its OTLP exporter at `http://127.0.0.1:4318`, for example `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318`. Compression must be `none`.
- **Claude Code:** `glassbox setup claude-code --otel` adds these to Claude Code's `settings.json` `env`:
  - `CLAUDE_CODE_ENABLE_TELEMETRY=1`
  - `OTEL_LOGS_EXPORTER=otlp`
  - `OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf`
  - `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318`
  - `OTEL_LOG_TOOL_DETAILS=1`

  **It refuses, and changes nothing, if any OpenTelemetry setting already exists** in the settings file or your environment: glassbox never overwrites or redirects existing telemetry. `--remove --otel` removes only entries that still have glassbox's values, and `--dry-run` shows the change first.

## What becomes what

| Input | Becomes |
|---|---|
| GenAI span `gen_ai.operation.name = execute_tool` (`gen_ai.tool.name`, `gen_ai.tool.call.id`, `.arguments`, `.result`) | a tool call and its result; a tool with a `command` argument is a shell command |
| OpenInference span `openinference.span.kind = TOOL` / `RETRIEVER` (`tool.name`, `input.value`, `output.value`) | a tool call and its result |
| GenAI `chat` / OpenInference `LLM` span (`gen_ai.output.messages`, `output.value`, model, token usage) | a model reply |
| GenAI `invoke_agent` / OpenInference `AGENT` span | a subagent run |
| OpenInference `CHAIN` or root span with `input.value` | a prompt |
| `gen_ai.tool.description` / `tool.description` | the tool inventory (a changed description is flagged) |
| Claude Code log `user_prompt`, `tool_result` | prompts and tool results that merge with the transcript (same prompt and tool-use ids) |
| Claude Code log `mcp_server_connection` | the MCP server inventory, including the version |

**Sessions** come from `gen_ai.conversation.id` or `session.id`, otherwise the trace id. **The agent** comes from `service.name` (Claude Code, Codex and Gemini are recognized); everything else is an SDK agent.

**Trace and span ids** from the source are kept, so glassbox events line up with the same spans in other tools.

## Security

- **Local only:** the receiver listens on 127.0.0.1.
- **Browsers are refused:** any request with an `Origin` header (a web page trying to post to localhost) gets 403. Only the OTLP content types are accepted, which a page can't send without a CORS preflight that the receiver never answers.
- **Limits:** bodies are capped at 8 MiB. Compressed bodies are refused.
- **Spooled, not written directly:** the receiver only decodes and appends to `<data dir>/spool/otlp/`. The normal import validates, redacts and records everything, exactly like transcripts.
- **No new dependencies:** protobuf is decoded by a small hand-written decoder for the OTLP messages only (fuzzed in CI).
