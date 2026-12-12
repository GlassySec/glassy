import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/App";
import { makeQueryClient } from "@/lib/queryClient";
import { navigate } from "@/lib/router";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => vi.unstubAllGlobals());

describe("what if on a rule's page", () => {
  it("shows what the rule would have done and how to apply it, without changing policy", async () => {
    const calls: { method: string; url: string }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        calls.push({ method: init?.method ?? "GET", url });
        if (url === "/api/v1/me") return json(404, {});
        if (url === "/api/v1/risks/summary")
          return json(200, {
            rules: [{ rule_id: "secret-read.ssh", title: "SSH key read", severity: "high", count: 1, last_ts: 1, owasp_id: null, heuristic: false }],
          });
        if (url.startsWith("/api/v1/risks")) return json(200, { items: [] });
        if (url.startsWith("/api/v1/simulate"))
          return json(200, {
            rule_id: "secret-read.ssh",
            decision: "block",
            days: 30,
            events: 40,
            actions: 3,
            sessions: 2,
            projects: 1,
            examples: [{ session_id: "s", event_id: "e", ts: 1, kind: "file_read", summary: "cat ~/.ssh/id_rsa" }],
            snippet: '[decisions]\n"secret-read.ssh" = "block"\n',
            command: "helmlock policy set secret-read.ssh block",
          });
        return json(404, {});
      }),
    );
    navigate("/risks?rule=secret-read.ssh");
    render(<App client={makeQueryClient()} />);
    expect(await screen.findByText("helmlock policy set secret-read.ssh block")).toBeTruthy();
    expect(screen.getByText("3")).toBeTruthy();
    expect(calls.every((c) => c.method === "GET")).toBe(true);
  });
});
