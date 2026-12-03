import { describe, expect, it } from "vitest";

import { buildTimeline, callSummary, filterBySurface, itemSeverity, mcpParts } from "@/lib/timeline";
import { ev, sampleEvents } from "@/test/fixtures";

describe("buildTimeline", () => {
  it("joins calls with results and nests subagent steps", () => {
    const items = buildTimeline(sampleEvents());
    expect(items.map((i) => i.type)).toEqual(["message", "tool", "tool", "subagent", "message"]);
    const bash = items[1];
    expect(bash?.type === "tool" && bash.result?.id).toBe("br");
    const sub = items[3];
    expect(sub?.type).toBe("subagent");
    if (sub?.type === "subagent") {
      expect(sub.result?.id).toBe("sar");
      expect(sub.children.map((c) => (c.type === "message" ? c.event.id : "?"))).toEqual(["ss"]);
    }
    expect(itemSeverity(items[2]!)).toBe("high");
  });

  it("keeps results whose call is missing, and unlinked subagent events", () => {
    const orphan = ev({ id: "o", kind: "tool_result", parent_id: "missing" });
    const stray = ev({ id: "x", kind: "assistant_message", agent_id: "zz", text: "hi" });
    const items = buildTimeline([orphan, stray]);
    expect(items.map((i) => i.type)).toEqual(["result", "message"]);
  });

  it("summarizes calls", () => {
    expect(callSummary(ev({ kind: "shell_command", input: { command: "ls -la" } }))).toBe("ls -la");
    expect(callSummary(ev({ kind: "file_read", file: { path: "/a.rs" } }))).toBe("/a.rs");
    expect(callSummary(ev({ kind: "web_fetch", input: { url: "https://x.test" } }))).toBe("https://x.test");
    expect(callSummary(ev({ kind: "tool_call", input: "raw text" }))).toBe("raw text");
    expect(mcpParts("mcp__github__create_issue")).toEqual({ server: "github", tool: "create_issue" });
    expect(mcpParts("Bash")).toBeNull();
  });
});

describe("filterBySurface", () => {
  it("keeps items with an event on the chosen surface", () => {
    const prompt = ev({ id: "p", kind: "user_prompt", text: "go", surface: "cognitive" });
    const call = ev({ id: "c", kind: "shell_command", input: { command: "ls" }, surface: "operational" });
    const result = ev({ id: "r", kind: "tool_result", parent_id: "c", surface: "contextual" });
    const items = buildTimeline([prompt, call, result]);
    expect(filterBySurface(items, null)).toHaveLength(2);
    expect(filterBySurface(items, "cognitive").map((i) => i.type)).toEqual(["message"]);
    // A tool item has an operational call and a contextual result.
    expect(filterBySurface(items, "contextual").map((i) => i.type)).toEqual(["tool"]);
    expect(filterBySurface(items, "operational").map((i) => i.type)).toEqual(["tool"]);
  });
});
