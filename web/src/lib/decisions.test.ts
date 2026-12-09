import { describe, expect, it } from "vitest";

import type { Decision } from "@/lib/api";
import { byEvent, decisionCounts, describeDecision, integrityLabel } from "@/lib/decisions";

function decision(over: Partial<Decision> = {}): Decision {
  return {
    id: "dec_1",
    event_id: "ev_1",
    tool_use_id: "t1",
    ts: 1,
    phase: "pre",
    decision: "block",
    enforced: true,
    paused: false,
    summary: "npm publish",
    rules: [{ id: "supply-chain.publish", decision: "block" }],
    message: "Publishing is restricted.",
    guidance: null,
    fail_mode: null,
    signed: true,
    approval: null,
    ...over,
  };
}

const outcome = (step: string, verdict: "approved" | "denied" | null = null) => ({
  id: "apr_1",
  step,
  verdict,
  scope: verdict === "approved" ? "once" : null,
  channel: verdict ? "ui" : null,
});

describe("describeDecision", () => {
  it("says what glassbox did, so a block doesn't look like a tool error", () => {
    expect(describeDecision(decision())).toEqual({ tone: "block", label: "Blocked by glassbox" });
    expect(describeDecision(decision({ decision: "observe" }))).toBeNull();
    expect(describeDecision(decision({ decision: "warn" }))?.label).toBe("glassbox warned");
    expect(describeDecision(decision({ decision: "warn", phase: "post", enforced: false }))?.label).toBe(
      "Detected after the action, not prevented",
    );
    expect(describeDecision(decision({ decision: "guide" }))?.label).toBe("glassbox guided the agent");
  });

  it("says how an ask ended", () => {
    const ask = (approval: Decision["approval"]) => describeDecision(decision({ decision: "ask", approval }))?.label;
    expect(ask(outcome("used", "approved"))).toBe("Asked, then approved (once)");
    expect(ask(outcome("answered", "denied"))).toBe("Asked, then denied");
    expect(ask(outcome("timed_out"))).toBe("Asked, no answer in time: denied (the request stayed open)");
    expect(ask(outcome("refused"))).toBe("Asked, but nobody could be asked: denied");
    expect(ask(outcome("requested"))).toBe("Asked, waiting for an answer");
    expect(ask(null)).toBe("Asked at the agent's own prompt");
  });

  it("tells pauses and glassbox's own failures apart from enforcement", () => {
    expect(describeDecision(decision({ paused: true, enforced: false }))?.label).toBe(
      "Enforcement paused: would have blocked",
    );
    expect(describeDecision(decision({ fail_mode: "closed" }))?.tone).toBe("block");
    expect(describeDecision(decision({ fail_mode: "open", decision: "observe" }))?.label).toBe(
      "glassbox failed, so it let the action run (fail open)",
    );
  });
});

describe("session summary helpers", () => {
  it("counts by what happened", () => {
    expect(
      decisionCounts([
        decision(),
        decision({ id: "d2" }),
        decision({ id: "d3", decision: "ask" }),
        decision({ id: "d4", paused: true, enforced: false }),
        decision({ id: "d5", decision: "observe" }),
      ]),
    ).toBe("2 blocked · 1 asked · 1 while paused");
    expect(decisionCounts([])).toBe("");
  });

  it("groups by event, skipping unlinked ones", () => {
    const m = byEvent([decision(), decision({ id: "d2", phase: "post" }), decision({ id: "d3", event_id: null })]);
    expect(m.get("ev_1")?.map((d) => d.id)).toEqual(["dec_1", "d2"]);
    expect(m.size).toBe(1);
  });

  it("names integrity events", () => {
    expect(integrityLabel("pause")).toBe("Enforcement paused");
    expect(integrityLabel("something_new")).toBe("something new");
  });
});
