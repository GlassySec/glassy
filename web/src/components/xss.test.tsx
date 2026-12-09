// Hostile transcript content must only ever become text.
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/App";
import { makeQueryClient } from "@/lib/queryClient";
import { navigate } from "@/lib/router";

import { TimelineItemView } from "@/components/EventCards";
import { Markdown } from "@/components/Markdown";
import { buildTimeline } from "@/lib/timeline";
import { mockApi, sampleEvents, session, XSS } from "@/test/fixtures";

function assertInert(container: HTMLElement) {
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("iframe")).toBeNull();
  for (const el of container.querySelectorAll("*")) {
    for (const attr of el.getAttributeNames()) {
      expect(attr.startsWith("on")).toBe(false);
    }
  }
  for (const a of container.querySelectorAll("a")) {
    expect(a.getAttribute("href") ?? "").not.toMatch(/^\s*javascript:/i);
  }
  expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
}

describe("XSS payloads render as text", () => {
  it("in markdown (raw HTML, javascript: links, images)", () => {
    const { container } = render(
      <Markdown text={`${XSS.script}\n\n${XSS.img}\n\n${XSS.jsLink}\n\n![x](https://evil.test/p.png)\n\n[ok](https://example.com)`} />,
    );
    assertInert(container);
    expect(container.textContent).toContain("click me");
    expect(container.textContent).toContain("[image: x]");
    const ok = container.querySelector('a[href="https://example.com/"]');
    expect(ok?.getAttribute("rel")).toContain("noopener");
    expect(ok?.getAttribute("target")).toBe("_blank");
  });

  it("in every timeline card, expanded", async () => {
    const items = buildTimeline(sampleEvents());
    const { container } = render(
      <div>
        {items.map((it, i) => (
          <TimelineItemView key={i} item={it} />
        ))}
      </div>,
    );
    // Expand everything collapsed so all bodies render.
    for (const b of container.querySelectorAll('button[aria-expanded="false"]')) {
      await userEvent.click(b as HTMLElement);
    }
    assertInert(container);
    expect(container.textContent).toContain(XSS.script); // prompt text, as text
    expect(container.textContent).toContain(XSS.file); // file name, as text
    expect(container.textContent).toContain("onerror"); // output, as text
  });
});

describe("XSS payloads on the overview", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    window.history.replaceState(null, "", "/");
  });

  it("render as text in the top findings and first-seen list", async () => {
    const hostile = {
      event_id: "e1",
      session_id: "s1",
      session_title: XSS.img,
      project_path: `/w/${XSS.script}`,
      ts: 1,
      kind: "shell_command",
      tool_name: "Bash",
      summary: XSS.jsLink,
      risk: { rule_id: "x", severity: "critical", title: XSS.img, explanation: XSS.script, heuristic: false },
    };
    const group = { count: 1, sessions: 1, latest: [hostile] };
    mockApi({
      "/api/v1/overview": {
        since: 0,
        sessions: 1,
        sessions_with_findings: 1,
        events: 1,
        by_severity: { critical: 1 },
        risky: group,
        secrets: group,
        secret_exposures: group,
        injection: group,
        new_domains: [{ kind: "domain", value: XSS.img, first_seen: 1, event_id: "e1", session_id: "s1", session_title: XSS.script }],
        new_mcp_servers: [],
        ledger: { records: 1, checkpoints: 0, last_checkpoint_at: null, uncovered: 1 },
      },
      "/api/v1/sessions": { sessions: [session({ id: "s1", agent: XSS.script })] },
      "/api/v1/verify": { ok: true, records: 1, blobs_checked: 1, checkpoints: 0, uncovered: 1, last_checkpoint_at: null, problem: null },
    });
    act(() => navigate("/"));
    const { container } = render(<App client={makeQueryClient()} />);
    const top = await screen.findByRole("list", { name: "Top findings" });
    await screen.findByText(new RegExp(`by ${XSS.script.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
    assertInert(container);
    expect(top.textContent).toContain(XSS.img);
  });
});
