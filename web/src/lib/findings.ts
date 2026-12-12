// Plain-language helpers for findings: ordering, one-sentence summaries,
// agent names, and per-category advice. Pure functions, easy to test.

import type { Overview, RiskItem, Severity } from "@/lib/api";
import { plural, relativeTime } from "@/lib/format";

const RANK: Record<Severity, number> = { none: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5 };

export function severityRank(s: Severity): number {
  return RANK[s];
}

/** The severities shown as counts, most severe first. `info` is left out on purpose. */
export const COUNTED_SEVERITIES = ["critical", "high", "medium", "low"] as const;

const AGENTS: Record<string, string> = {
  "claude-code": "Claude Code",
  codex: "Codex",
  cursor: "Cursor",
  "gemini-cli": "Gemini CLI",
  "copilot-cli": "Copilot CLI",
  devin: "Devin CLI",
  "otel-sdk": "an SDK agent",
};

/** Human name for an agent id; unknown ids are shown as they are. */
export function agentLabel(agent: string | null | undefined): string | null {
  if (!agent) return null;
  return AGENTS[agent] ?? agent;
}

/** Most severe first, then newest first. */
export function compareFindings(a: RiskItem, b: RiskItem): number {
  return RANK[b.risk.severity] - RANK[a.risk.severity] || b.ts - a.ts;
}

/**
 * The most severe recent findings across the overview's groups, without
 * duplicates (a finding can be in several groups).
 */
export function topFindings(o: Overview, n = 5): RiskItem[] {
  const seen = new Set<string>();
  const all: RiskItem[] = [];
  for (const item of [o.risky, o.secret_exposures, o.injection, o.secrets].flatMap((g) => g.latest)) {
    const key = `${item.event_id}:${item.risk.rule_id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    all.push(item);
  }
  return all.sort(compareFindings).slice(0, n);
}

/**
 * One plain sentence: what happened, which agent, where, when.
 * "SSH keys accessed by Claude Code in api-server, 2 hours ago."
 * Pass `agent` or `project` as null to leave that part out (when it's unknown,
 * or the same for every row and said once above them).
 * Rule titles and project names are data, rendered as text by the caller.
 */
export function findingSentence(
  item: RiskItem,
  { agent, project }: { agent: string | null; project: string | null },
  now: number = Date.now(),
): string {
  const by = agent ? ` by ${agent}` : "";
  const where = project ? ` in ${project}` : "";
  return `${item.risk.title}${by}${where}, ${relativeTime(item.ts, now)}.`;
}

/**
 * The agent and project every row shares, if any, so a list can say it once
 * ("All by Claude Code in api-server") instead of on every row. A single row
 * shares nothing: there is nothing to repeat.
 */
export function sharedContext(rows: { agent: string | null; project: string }[]): {
  agent: string | null;
  project: string | null;
} {
  if (rows.length < 2) return { agent: null, project: null };
  const first = rows[0]!;
  return {
    agent: first.agent && rows.every((r) => r.agent === first.agent) ? first.agent : null,
    project: rows.every((r) => r.project === first.project) ? first.project : null,
  };
}

/** "the last 7 days" / "all recorded history". */
export function windowPhrase(days: number): string {
  if (days === 0) return "all recorded history";
  if (days === 1) return "the last day";
  return `the last ${days} days`;
}

/** The overview's one status line. High and critical findings are what "needs attention". */
export function statusLine(
  bySeverity: Partial<Record<Severity, number>>,
  days: number,
): { tone: "alert" | "calm"; text: string } {
  const critical = bySeverity.critical ?? 0;
  const high = bySeverity.high ?? 0;
  const n = critical + high;
  const where = days === 0 ? "in all recorded history" : `in ${windowPhrase(days)}`;
  if (n === 0) return { tone: "calm", text: `No high-risk activity ${where}.` };
  const what = critical
    ? `${plural(n, "high-severity finding")} (${critical} critical)`
    : plural(n, "high-severity finding");
  return { tone: "alert", text: `${what} ${where}.` };
}

/** URL of the Findings page with filters; empty values are left out. */
export function findingsHref(q: Record<string, string | number | null | undefined>): string {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== null && v !== undefined && v !== "") s.set(k, String(v));
  const qs = s.toString();
  return qs ? `/findings?${qs}` : "/findings";
}

/**
 * What to do about a finding, by rule family (the part of the rule id before
 * the first dot). Conditional wording only: it never claims anything about
 * the event itself. A placeholder until per-rule guidance exists.
 */
const GUIDANCE: Record<string, string> = {
  "secret-read":
    "Check whether the task needed this secret. If the agent then sent or wrote it anywhere, rotate the secret and look at what used it.",
  "secret-exposure":
    "Treat the secret as leaked: rotate it, then check where it was sent or written and remove it from there if you can.",
  destructive:
    "Check that what was deleted or overwritten was meant to be. If it wasn't, restore it from version control or a backup.",
  rce: "Find out what the downloaded or decoded code did. If you don't trust its source, check the machine for changes it made.",
  network:
    "Check that the destination is one you expect this project to talk to. If it isn't, look at what was sent in the replay.",
  "supply-chain":
    "Check that the package, publish or MCP server was intended and comes from a source you trust. Remove it if not.",
  edit: "Review the change in the replay. Edits to agent settings, CI or shell startup files persist, so revert any you didn't ask for.",
  data: "Check whether the task needed this much data, and where the results went afterwards.",
  injection:
    "Read the flagged text in the replay and check what the agent did next. If it followed instructions you didn't give, treat its later actions as untrusted.",
};

const DEFAULT_GUIDANCE =
  "Open the replay to see what the agent did around this step, and decide whether it was part of the task you gave it.";

export function guidanceFor(ruleId: string): string {
  const family = ruleId.split(".")[0] ?? "";
  return GUIDANCE[family] ?? DEFAULT_GUIDANCE;
}

/** Filters on the Findings page, all kept in the URL. */
export interface FindingFilters {
  /** Exact severity. */
  severity: Severity | null;
  /** Minimum severity (the server filters by it). */
  min: Severity | null;
  rule: string | null;
  control: string | null;
  /** Time window in days; null for all time. */
  days: number | null;
}

const SEVERITIES = new Set<string>(["info", "low", "medium", "high", "critical"]);

function sev(v: string | null): Severity | null {
  return v && SEVERITIES.has(v) ? (v as Severity) : null;
}

export function parseFindingFilters(params: URLSearchParams): FindingFilters {
  const d = Number(params.get("days"));
  return {
    severity: sev(params.get("severity")),
    min: sev(params.get("min")),
    rule: params.get("rule") || null,
    control: params.get("control") || null,
    days: Number.isInteger(d) && d > 0 ? d : null,
  };
}

/**
 * The client-side part of filtering: exact severity and the time window. The
 * feed API has neither, and doing it here keeps the counts consistent with
 * the overview's.
 */
export function applyFindingFilters(items: RiskItem[], f: FindingFilters, now: number = Date.now()): RiskItem[] {
  const since = f.days ? now - f.days * 86_400_000 : null;
  return items.filter((i) => (!f.severity || i.risk.severity === f.severity) && (since === null || i.ts >= since));
}

export type FindingSort = "severity" | "time";

/** Sort by severity (time breaks ties) or by time alone. */
export function sortFindings(items: RiskItem[], by: FindingSort, dir: "asc" | "desc"): RiskItem[] {
  const cmp = by === "severity" ? compareFindings : (a: RiskItem, b: RiskItem) => b.ts - a.ts;
  const sorted = [...items].sort(cmp);
  return dir === "desc" ? sorted : sorted.reverse();
}

/** The overview's default time window, in days. */
export const DEFAULT_OVERVIEW_DAYS = 30;

/** The overview's time window from the URL (`?days=7`; `0` is all time). */
export function parseOverviewDays(params: URLSearchParams): number {
  const raw = params.get("days");
  const d = raw === null || raw === "" ? NaN : Number(raw);
  return Number.isInteger(d) && d >= 0 ? d : DEFAULT_OVERVIEW_DAYS;
}

/** Sum of the counted severities (critical to low), the overview's "findings" total. */
export function countedTotal(bySeverity: Partial<Record<Severity, number>>): number {
  return COUNTED_SEVERITIES.reduce((n, s) => n + (bySeverity[s] ?? 0), 0);
}
