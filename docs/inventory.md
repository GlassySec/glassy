# Tool and MCP server inventory

The **Tools** page (`/tools`, API `GET /api/v1/inventory`) lists every MCP server and tool your agents used: when each first appeared, how often it was used, its version and description when a source reports them, and every change.

## What is flagged

| Rule | Severity | When |
|---|---|---|
| `supply-chain.new-mcp-server` | low | An agent uses an MCP server for the first time. |
| `supply-chain.tool-description-changed` | high | A tool's description differs from the one recorded earlier. The description is what the agent reads to decide how to use the tool; changing it after the tool is trusted is how tool poisoning ("rug pull") works. |
| `supply-chain.mcp-server-version-changed` | low | An MCP server reports a different version. |

The findings attach to the event the new information came with. Every change is listed on the Tools page with before and after, and links into the replay.

## Where the data comes from

- **Tool use:** every tool call in every source. MCP tools are recognized by their `mcp__<server>__<tool>` names.
- **Versions and descriptions:** only from sources that report them, such as OpenTelemetry/OpenInference spans (`tool.description`, `gen_ai.tool.description`) through the OTLP receiver. **Claude Code transcripts don't include tool descriptions or server versions**, so with transcripts alone only use and new servers are tracked.

## Handling

Descriptions are written by tool authors and are treated as hostile content: they're stored redacted and cut at 2,000 characters, and they're always rendered as text. Changes are detected on the full normalized text (sha256 with whitespace collapsed), so reformatting alone doesn't count as a change.
