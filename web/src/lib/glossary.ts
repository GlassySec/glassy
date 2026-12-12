// Plain-language explanations of the jargon the UI uses, shown in <InfoTip>.
// Keep each to one or two short sentences; say what it means for the user.

export const GLOSSARY = {
  "mcp-server":
    "An MCP server is an add-on that gives an agent extra tools, like database access or a browser. New or changed servers are worth a look, because they decide what the agent can do.",
  "prompt-injection":
    "Prompt injection is text from outside (a web page, a file, a tool's output) that tries to give the agent instructions. helmlock spots it with patterns, so it can misfire.",
  "causal-chain":
    "The causal chain lists what the agent had read and reasoned just before an action, back to your prompt. It shows what the agent could have acted on; it can't prove why.",
  "tamper-evident-log":
    "helmlock records every event in a hash-chained, signed log. If any record is changed or deleted later, verification fails, so you can trust what you see.",
  heuristic: "A heuristic is a pattern-based guess. It can flag harmless content or miss a real attack.",
  "control-tag":
    "Control tags say which compliance controls (SOC 2, OWASP) a finding is evidence for. helmlock doesn't decide compliance; an auditor does.",
  "tool-poisoning":
    "Tool poisoning is when a tool's description changes after you started using it, to slip new instructions to the agent.",
} as const;

export type GlossaryTerm = keyof typeof GLOSSARY;
