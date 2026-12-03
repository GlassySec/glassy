// Synthetic API payloads for UI tests (never real transcripts). Several
// fields carry XSS payloads on purpose.
import { vi } from "vitest";

import type { AgentEvent, Session } from "@/lib/api";

export const XSS = {
  script: "<script>window.__pwned = 1</script>",
  img: '<img src=x onerror="window.__pwned=1">',
  jsLink: "[click me](javascript:window.__pwned=1)",
  file: '/tmp/"><img src=x onerror=alert(1)>.ts',
};

export function session(over: Partial<Session> = {}): Session {
  return {
    id: "s1",
    agent: "claude-code",
    project_path: "/tmp/demo",
    git_branch: "main",
    title: "Fix the failing build",
    started_at: 1_768_471_200_000,
    ended_at: 1_768_471_560_000,
    models: ["claude-sonnet-4-5"],
    tokens: { input: 316, output: 97, cache_read: 1000, cache_creation: 10 },
    cost_usd: 0.0123,
    action_count: 4,
    files_changed: 0,
    event_count: 6,
    risk_max: "none",
    risk_counts: {},
    ...over,
  };
}

let n = 0;
export function ev(over: Partial<AgentEvent>): AgentEvent {
  n += 1;
  return {
    id: `e${n}`,
    parent_id: null,
    agent_id: null,
    seq: n,
    ts: 1_768_471_200_000 + n * 1000,
    kind: "system",
    tool_name: null,
    tool_use_id: null,
    prompt_id: null,
    text: null,
    input: null,
    input_truncated: false,
    output: null,
    exit_code: null,
    exit_code_origin: null,
    is_error: false,
    duration_ms: null,
    model: null,
    file: null,
    sources: ["transcript"],
    risk_max: "none",
    raw: null,
    ...over,
  };
}

/** A small session: prompt, a failing Bash, an edit, a subagent with one step. */
export function sampleEvents(): AgentEvent[] {
  const prompt = ev({ id: "p", kind: "user_prompt", text: "Fix it " + XSS.script });
  const bash = ev({ id: "b", kind: "shell_command", tool_name: "Bash", tool_use_id: "t1", input: { command: "cargo build" } });
  const bashRes = ev({
    id: "br",
    kind: "tool_result",
    parent_id: "b",
    tool_name: "Bash",
    tool_use_id: "t1",
    is_error: true,
    exit_code: 101,
    exit_code_origin: "parsed_from_text",
    output: { preview: "Exit code 101\n" + XSS.img, bytes: 40, truncated: false, has_full: false },
    risk_max: "medium",
    risks: [
      {
        rule_id: "injection.instructions-in-output",
        severity: "medium",
        title: "Possible prompt injection in tool output",
        explanation: "Heuristic.",
        owasp_id: "ASI01",
        controls: ["SOC2:CC6.6", "OWASP-ASI:ASI01"],
        heuristic: true,
      },
    ],
  });
  const edit = ev({
    id: "ed",
    kind: "file_edit",
    tool_name: "Edit",
    tool_use_id: "t2",
    file: { path: XSS.file, op: "edit" },
    input: { file_path: XSS.file },
    risk_max: "high",
    risks: [
      {
        rule_id: "edit.ci-config",
        severity: "high",
        title: "CI configuration changed",
        explanation: "CI runs with secrets. Matched: `" + XSS.img + "`",
        owasp_id: "ASI04",
        controls: ["SOC2:CC6.8", "OWASP-ASI:ASI04"],
        heuristic: false,
      },
    ],
  });
  const editRes = ev({
    id: "edr",
    kind: "tool_result",
    parent_id: "ed",
    tool_use_id: "t2",
    file: { path: XSS.file, op: "edit", hunks: [{ old_start: 1, old_lines: 1, new_start: 1, new_lines: 1, lines: ["-a", "+" + XSS.script] }] },
    output: { preview: "updated", bytes: 7, truncated: false, has_full: false },
  });
  const sub = ev({ id: "sa", kind: "subagent", tool_name: "Agent", tool_use_id: "t3", input: { description: "Explore", subagent_type: "Explore" } });
  const subStep = ev({ id: "ss", kind: "assistant_message", agent_id: "a1", parent_id: "sa", text: "found it" });
  const subRes = ev({ id: "sar", kind: "tool_result", parent_id: "sa", tool_use_id: "t3", output: { preview: "done", bytes: 4, truncated: false, has_full: false } });
  const reply = ev({ id: "r", kind: "assistant_message", text: "All fixed. " + XSS.jsLink + " " + XSS.img, model: "claude-sonnet-4-5" });
  return [prompt, bash, bashRes, edit, editRes, sub, subStep, subRes, reply];
}

/** Route `fetch` to canned JSON by path prefix. */
export function mockApi(routes: Record<string, unknown | (() => { status: number })>) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    const path = url.replace(/^https?:\/\/[^/]+/, "");
    const key = Object.keys(routes)
      .sort((a, b) => b.length - a.length)
      .find((k) => path.startsWith(k));
    const hit = key ? routes[key] : undefined;
    if (typeof hit === "function") {
      const { status } = (hit as () => { status: number })();
      return { ok: false, status, json: async () => ({}) } as Response;
    }
    if (hit === undefined) return { ok: false, status: 404, json: async () => ({}) } as Response;
    return { ok: true, status: 200, json: async () => hit } as Response;
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
