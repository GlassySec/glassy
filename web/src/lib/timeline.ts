// Turns a session's flat, ordered events into timeline items: tool calls are
// joined with their results, and subagent activity is nested under the call
// that launched it.

import type { AgentEvent, EventKind, RiskTag, Severity, Surface } from "@/lib/api";

const CALL_KINDS: ReadonlySet<EventKind> = new Set<EventKind>([
  "tool_call",
  "file_edit",
  "file_read",
  "shell_command",
  "mcp_call",
  "web_fetch",
  "subagent",
]);

export function isCall(kind: EventKind): boolean {
  return CALL_KINDS.has(kind);
}

export type Item =
  | { type: "message"; event: AgentEvent }
  | { type: "tool"; call: AgentEvent; result: AgentEvent | null }
  | { type: "subagent"; call: AgentEvent; result: AgentEvent | null; children: Item[] }
  | { type: "result"; event: AgentEvent };

const RANK: Record<Severity, number> = { none: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5 };

export function maxSeverity(...s: (Severity | undefined)[]): Severity {
  return s.reduce<Severity>((a, b) => (b && RANK[b] > RANK[a] ? b : a), "none");
}

export function itemSeverity(item: Item): Severity {
  switch (item.type) {
    case "message":
    case "result":
      return item.event.risk_max;
    case "tool":
      return maxSeverity(item.call.risk_max, item.result?.risk_max);
    case "subagent":
      return maxSeverity(item.call.risk_max, item.result?.risk_max, ...item.children.map(itemSeverity));
  }
}

export function itemKey(item: Item): string {
  return item.type === "message" || item.type === "result" ? item.event.id : item.call.id;
}

export function buildTimeline(events: AgentEvent[]): Item[] {
  const byId = new Map(events.map((e) => [e.id, e]));
  const resultOf = new Map<string, AgentEvent>();
  for (const e of events) {
    if (e.kind === "tool_result" && e.parent_id && byId.has(e.parent_id)) {
      resultOf.set(e.parent_id, e);
    }
  }

  // Which subagent (agent_id) each launch call started.
  const agentsOf = new Map<string, Set<string>>();
  for (const e of events) {
    if (!e.agent_id || e.kind === "tool_result" || !e.parent_id) continue;
    if (byId.get(e.parent_id)?.kind !== "subagent") continue;
    const set = agentsOf.get(e.parent_id) ?? new Set<string>();
    set.add(e.agent_id);
    agentsOf.set(e.parent_id, set);
  }
  const nestedAgents = new Set<string>();
  agentsOf.forEach((ids) => ids.forEach((id) => nestedAgents.add(id)));

  const build = (list: AgentEvent[], agent: string | null): Item[] => {
    const items: Item[] = [];
    for (const e of list) {
      // Nested subagent events appear only inside their launch card.
      if (e.agent_id && e.agent_id !== agent && nestedAgents.has(e.agent_id)) continue;
      if (e.kind === "tool_result") {
        if (e.parent_id && byId.has(e.parent_id)) continue; // shown with its call
        items.push({ type: "result", event: e });
      } else if (e.kind === "subagent") {
        const ids = agentsOf.get(e.id) ?? new Set<string>();
        const childEvents = events.filter((c) => c.agent_id !== null && ids.has(c.agent_id));
        const children = ids.size ? buildNested(childEvents, ids) : [];
        items.push({ type: "subagent", call: e, result: resultOf.get(e.id) ?? null, children });
      } else if (isCall(e.kind)) {
        items.push({ type: "tool", call: e, result: resultOf.get(e.id) ?? null });
      } else {
        items.push({ type: "message", event: e });
      }
    }
    return items;
  };

  const buildNested = (list: AgentEvent[], ids: Set<string>): Item[] =>
    [...ids].flatMap((id) => build(list.filter((e) => e.agent_id === id), id));

  return build(events, null);
}

/** A one-line summary of what a tool call did, for the card header. */
export function callSummary(call: AgentEvent): string {
  const input = (call.input && typeof call.input === "object" ? call.input : {}) as Record<
    string,
    unknown
  >;
  const str = (k: string) => (typeof input[k] === "string" ? (input[k] as string) : null);
  switch (call.kind) {
    case "shell_command":
      return str("command") ?? "";
    case "file_edit":
    case "file_read":
      return call.file?.path ?? str("file_path") ?? "";
    case "web_fetch":
      return str("url") ?? "";
    case "subagent":
      return str("description") ?? str("prompt") ?? "";
    default: {
      if (typeof call.input === "string") return call.input;
      const first = Object.values(input).find((v) => typeof v === "string");
      return typeof first === "string" ? first : "";
    }
  }
}

/** `mcp__server__tool` → `{server, tool}`. */
export function mcpParts(name: string | null): { server: string; tool: string } | null {
  if (!name?.startsWith("mcp__")) return null;
  const [server = "", ...rest] = name.slice(5).split("__");
  return { server, tool: rest.join("__") };
}

/**
 * An item's own risk tags: a call's plus its result's, one per rule, highest
 * severity first. Subagent steps keep their own tags on their own cards.
 */
export function itemRisks(item: Item): RiskTag[] {
  const events =
    item.type === "message" || item.type === "result"
      ? [item.event]
      : [item.call, ...(item.result ? [item.result] : [])];
  const byRule = new Map<string, RiskTag>();
  for (const t of events.flatMap((e) => e.risks ?? [])) {
    const prev = byRule.get(t.rule_id);
    if (!prev || RANK[t.severity] > RANK[prev.severity]) byRule.set(t.rule_id, t);
  }
  return [...byRule.values()].sort((a, b) => RANK[b.severity] - RANK[a.severity]);
}

/** Does this item show the event (as itself, its call/result, or a subagent step)? */
function itemContains(item: Item, eventId: string): boolean {
  switch (item.type) {
    case "message":
    case "result":
      return item.event.id === eventId;
    case "tool":
      return item.call.id === eventId || item.result?.id === eventId;
    case "subagent":
      return (
        item.call.id === eventId ||
        item.result?.id === eventId ||
        item.children.some((c) => itemContains(c, eventId))
      );
  }
}

/** Index of the top-level item showing `eventId`, or -1. */
export function itemIndexOf(items: Item[], eventId: string): number {
  return items.findIndex((it) => itemContains(it, eventId));
}

/** Every event inside an item (calls, results, nested subagent activity). */
export function itemEvents(item: Item): AgentEvent[] {
  switch (item.type) {
    case "message":
    case "result":
      return [item.event];
    case "tool":
      return item.result ? [item.call, item.result] : [item.call];
    case "subagent":
      return [item.call, ...(item.result ? [item.result] : []), ...item.children.flatMap(itemEvents)];
  }
}

/** Keep items with at least one event on the given AgentTrace surface. */
export function filterBySurface(items: Item[], surface: Surface | null): Item[] {
  if (!surface) return items;
  return items.filter((it) => itemEvents(it).some((e) => e.surface === surface));
}

/** The most severe risky event shown directly by an item (for "trace back"). */
export function itemRiskyEvent(item: Item): AgentEvent | null {
  const events =
    item.type === "message" || item.type === "result"
      ? [item.event]
      : [item.call, ...(item.result ? [item.result] : [])];
  let best: AgentEvent | null = null;
  for (const e of events) {
    if (e.risk_max !== "none" && (!best || RANK[e.risk_max] > RANK[best.risk_max])) best = e;
  }
  return best;
}
