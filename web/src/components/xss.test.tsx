// Hostile transcript content must only ever become text.
import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { TimelineItemView } from "@/components/EventCards";
import { Markdown } from "@/components/Markdown";
import { buildTimeline } from "@/lib/timeline";
import { sampleEvents, XSS } from "@/test/fixtures";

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
