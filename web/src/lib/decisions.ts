// glassbox's own decisions about a session's actions, for the replay: what
// the hook did (blocked, asked and how it ended, warned, guided) and why.
// Found in a hands-on test: blocked calls looked like ordinary tool errors.

import { createContext, useContext } from "react";

import type { Decision } from "@/lib/api";

export type DecisionTone = "block" | "ask" | "warn" | "info";

export interface DecisionView {
  tone: DecisionTone;
  label: string;
}

const WOULD: Record<Decision["decision"], string> = {
  block: "blocked",
  ask: "asked",
  guide: "guided the agent",
  warn: "warned",
  observe: "observed",
};

function askLabel(d: Decision): string {
  const a = d.approval;
  // No approval receipts: the agent's own prompt asked.
  if (!a) return "Asked at the agent's own prompt";
  if (a.verdict === "approved") return `Asked, then approved${a.scope ? ` (${a.scope})` : ""}`;
  if (a.verdict === "denied") return "Asked, then denied";
  switch (a.step) {
    case "timed_out":
      return "Asked, no answer in time: denied (the request stayed open)";
    case "refused":
      return "Asked, but nobody could be asked: denied";
    default:
      return "Asked, waiting for an answer";
  }
}

/** One line saying what glassbox did about an action; `null` when it only observed. */
export function describeDecision(d: Decision): DecisionView | null {
  if (d.fail_mode === "closed") return { tone: "block", label: "glassbox failed, so it denied the action (fail closed)" };
  if (d.fail_mode === "open") return { tone: "warn", label: "glassbox failed, so it let the action run (fail open)" };
  if (d.decision === "observe") return null;
  if (d.paused && !d.enforced) return { tone: "info", label: `Enforcement paused: would have ${WOULD[d.decision]}` };
  switch (d.decision) {
    case "block":
      return { tone: "block", label: "Blocked by glassbox" };
    case "ask":
      return { tone: "ask", label: askLabel(d) };
    case "guide":
      return { tone: "info", label: d.phase === "pre" ? "glassbox guided the agent" : "glassbox guided the agent after the action" };
    case "warn":
      return { tone: "warn", label: d.enforced ? "glassbox warned" : "Detected after the action, not prevented" };
  }
}

/** Counts for a session's summary line, e.g. "2 blocked · 1 asked". */
export function decisionCounts(decisions: Decision[]): string {
  const n = { blocked: 0, asked: 0, warned: 0, guided: 0, paused: 0, failed: 0 };
  for (const d of decisions) {
    if (d.fail_mode) n.failed += 1;
    else if (d.paused && !d.enforced && d.decision !== "observe") n.paused += 1;
    else if (d.decision === "block") n.blocked += 1;
    else if (d.decision === "ask") n.asked += 1;
    else if (d.decision === "warn") n.warned += 1;
    else if (d.decision === "guide") n.guided += 1;
  }
  const parts = [
    n.blocked ? `${n.blocked} blocked` : "",
    n.asked ? `${n.asked} asked` : "",
    n.warned ? `${n.warned} warned` : "",
    n.guided ? `${n.guided} guided` : "",
    n.paused ? `${n.paused} while paused` : "",
    n.failed ? `${n.failed} where glassbox failed` : "",
  ];
  return parts.filter(Boolean).join(" · ");
}

const INTEGRITY: Record<string, string> = {
  pause: "Enforcement paused",
  resume: "Enforcement resumed",
  hook_removed: "glassbox's hook removed",
  hook_restored: "glassbox's hook restored",
  policy_fallback: "Policy fell back to the last good one",
  session_context_reset: "Session history changed or reset",
};

/** A readable name for an integrity event kind. */
export function integrityLabel(kind: string): string {
  return INTEGRITY[kind] ?? kind.replaceAll("_", " ");
}

/** Decisions by the event they're about. */
export function byEvent(decisions: Decision[]): Map<string, Decision[]> {
  const m = new Map<string, Decision[]>();
  for (const d of decisions) {
    if (!d.event_id) continue;
    const list = m.get(d.event_id) ?? [];
    list.push(d);
    m.set(d.event_id, list);
  }
  return m;
}

/** The session's decisions by event, for the timeline cards. */
export const DecisionsContext = createContext<ReadonlyMap<string, Decision[]>>(new Map());

/** The decisions about any of these events. */
export function useDecisionsFor(...ids: (string | null | undefined)[]): Decision[] {
  const all = useContext(DecisionsContext);
  return ids.flatMap((id) => (id ? (all.get(id) ?? []) : []));
}
