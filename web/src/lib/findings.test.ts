import { describe, expect, it } from "vitest";

import type { Overview, RiskItem, Severity } from "@/lib/api";
import {
  agentLabel,
  countedTotal,
  findingSentence,
  findingsHref,
  parseOverviewDays,
  sharedContext,
  statusLine,
  topFindings,
} from "@/lib/findings";
import { relativeTime } from "@/lib/format";

const NOW = Date.UTC(2026, 11, 8, 12, 0, 0);
const HOUR = 3_600_000;

function item(event: string, severity: Exclude<Severity, "none">, ts: number, rule = `r.${event}`): RiskItem {
  return {
    event_id: event,
    session_id: "s1",
    session_title: "t",
    project_path: "/work/api-server",
    ts,
    kind: "shell_command",
    tool_name: "Bash",
    summary: "x",
    risk: { rule_id: rule, severity, title: "SSH keys accessed", explanation: "e", heuristic: false },
  };
}

const group = (latest: RiskItem[]) => ({ count: latest.length, sessions: 1, latest });

function overview(groups: Partial<Record<"risky" | "secrets" | "secret_exposures" | "injection", RiskItem[]>>): Overview {
  return {
    since: 0,
    sessions: 1,
    sessions_with_findings: 1,
    events: 1,
    by_severity: {},
    risky: group(groups.risky ?? []),
    secrets: group(groups.secrets ?? []),
    secret_exposures: group(groups.secret_exposures ?? []),
    injection: group(groups.injection ?? []),
    new_domains: [],
    new_mcp_servers: [],
    ledger: { records: 0, checkpoints: 0, last_checkpoint_at: null, uncovered: 0 },
  };
}

describe("topFindings", () => {
  it("merges the groups, drops duplicates, and orders by severity then recency", () => {
    const dup = item("a", "high", NOW - 5 * HOUR);
    const o = overview({
      risky: [dup, item("b", "critical", NOW - 9 * HOUR)],
      secret_exposures: [dup],
      secrets: [item("c", "medium", NOW), item("d", "high", NOW - HOUR)],
      injection: [item("e", "low", NOW)],
    });
    expect(topFindings(o).map((i) => i.event_id)).toEqual(["b", "d", "a", "c", "e"]);
    expect(topFindings(o, 2).map((i) => i.event_id)).toEqual(["b", "d"]);
  });

  it("keeps two rules on the same event apart", () => {
    const o = overview({ risky: [item("a", "high", NOW, "r1"), item("a", "high", NOW, "r2")] });
    expect(topFindings(o)).toHaveLength(2);
  });
});

describe("findingSentence", () => {
  it("says what happened, which agent, where and when", () => {
    expect(findingSentence(item("a", "high", NOW - 2 * HOUR), { agent: "Claude Code", project: "api-server" }, NOW)).toBe(
      "SSH keys accessed by Claude Code in api-server, 2 hours ago.",
    );
  });

  it("leaves out the agent when it isn't known", () => {
    expect(findingSentence(item("a", "high", NOW - 30 * 60_000), { agent: null, project: "api-server" }, NOW)).toBe(
      "SSH keys accessed in api-server, 30 minutes ago.",
    );
  });

  it("leaves out what every row shares", () => {
    expect(findingSentence(item("a", "high", NOW - 2 * HOUR), { agent: null, project: null }, NOW)).toBe(
      "SSH keys accessed, 2 hours ago.",
    );
  });
});

describe("statusLine", () => {
  it("counts high and critical findings, naming the window", () => {
    expect(statusLine({ critical: 1, high: 2, medium: 9 }, 7)).toEqual({
      tone: "alert",
      text: "3 high-severity findings (1 critical) in the last 7 days.",
    });
    expect(statusLine({ high: 1 }, 0).text).toBe("1 high-severity finding in all recorded history.");
  });

  it("is calm when only lower severities fired", () => {
    expect(statusLine({ medium: 4, low: 1 }, 30)).toEqual({ tone: "calm", text: "No high-risk activity in the last 30 days." });
  });
});

describe("helpers", () => {
  it("names agents and keeps unknown ids", () => {
    expect(agentLabel("gemini-cli")).toBe("Gemini CLI");
    expect(agentLabel("new-agent")).toBe("new-agent");
    expect(agentLabel(undefined)).toBeNull();
  });

  it("builds Findings links without empty filters", () => {
    expect(findingsHref({ severity: "high", days: 7, rule: null })).toBe("/findings?severity=high&days=7");
    expect(findingsHref({ days: null })).toBe("/findings");
  });

  it("formats relative times", () => {
    expect(relativeTime(NOW - 10_000, NOW)).toBe("just now");
    expect(relativeTime(NOW - 26 * HOUR, NOW)).toBe("yesterday");
    expect(relativeTime(NOW - 14 * 24 * HOUR, NOW)).toBe("2 weeks ago");
  });
});

describe("overview window and totals", () => {
  it("reads the window from the URL, defaulting to 30 days", () => {
    expect(parseOverviewDays(new URLSearchParams(""))).toBe(30);
    expect(parseOverviewDays(new URLSearchParams("days=7"))).toBe(7);
    expect(parseOverviewDays(new URLSearchParams("days=0"))).toBe(0);
    expect(parseOverviewDays(new URLSearchParams("days=-1"))).toBe(30);
    expect(parseOverviewDays(new URLSearchParams("days=abc"))).toBe(30);
  });

  it("totals the counted severities and leaves info out", () => {
    expect(countedTotal({ critical: 1, high: 2, medium: 3, low: 4, info: 100 })).toBe(10);
    expect(countedTotal({})).toBe(0);
  });
});

describe("sharedContext", () => {
  it("finds the agent and project every row shares", () => {
    const rows = [
      { agent: "Claude Code", project: "api" },
      { agent: "Claude Code", project: "api" },
    ];
    expect(sharedContext(rows)).toEqual({ agent: "Claude Code", project: "api" });
  });

  it("shares nothing that differs, nothing unknown, and nothing for one row", () => {
    expect(sharedContext([{ agent: "Claude Code", project: "api" }, { agent: "Codex", project: "api" }])).toEqual({ agent: null, project: "api" });
    expect(sharedContext([{ agent: null, project: "api" }, { agent: null, project: "web" }])).toEqual({ agent: null, project: null });
    expect(sharedContext([{ agent: "Codex", project: "api" }])).toEqual({ agent: null, project: null });
  });
});
