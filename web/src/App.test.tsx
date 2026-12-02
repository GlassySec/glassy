import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/App";
import { makeQueryClient } from "@/lib/queryClient";
import { navigate } from "@/lib/router";
import { mockApi, sampleEvents, session } from "@/test/fixtures";

function renderApp() {
  return render(<App client={makeQueryClient()} />);
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState(null, "", "/");
});

describe("App shell", () => {
  it("says what to do when there are no sessions", async () => {
    mockApi({ "/api/v1/sessions": { sessions: [] } });
    renderApp();
    expect(await screen.findByRole("heading", { name: /no sessions recorded yet/i })).toBeInTheDocument();
  });

  it("asks for the sign-in link on 401", async () => {
    mockApi({ "/api/v1/sessions": () => ({ status: 401 }) });
    renderApp();
    expect(await screen.findByRole("heading", { name: /sign-in link needed/i })).toBeInTheDocument();
  });

  it("toggles dark mode and remembers it", async () => {
    mockApi({ "/api/v1/sessions": { sessions: [] } });
    renderApp();
    expect(document.documentElement).not.toHaveClass("dark");
    await userEvent.click(screen.getByRole("button", { name: /switch to dark mode/i }));
    expect(document.documentElement).toHaveClass("dark");
    expect(window.localStorage.getItem("blackbox.theme")).toBe("dark");
  });
});

describe("Sessions list", () => {
  const sessions = [
    session({ id: "a", title: "Refactor parser", project_path: "/w/alpha", started_at: 3 }),
    session({ id: "b", title: "Fix CI", project_path: "/w/beta", started_at: 2, risk_max: "high" }),
  ];

  it("lists, filters and opens sessions with the keyboard", async () => {
    mockApi({ "/api/v1/sessions": { sessions }, "/api/v1/sessions/b/events": { events: [], total: 0, next_offset: null }, "/api/v1/sessions/b": sessions[1] });
    renderApp();
    const list = await screen.findByRole("list", { name: "Sessions" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
    expect(within(list).getByText("high")).toBeInTheDocument();

    await userEvent.type(screen.getByPlaceholderText(/filter by title/i), "beta");
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    expect(within(list).getByText("Fix CI")).toBeInTheDocument();

    await userEvent.clear(screen.getByPlaceholderText(/filter by title/i));
    (document.activeElement as HTMLElement | null)?.blur();
    await userEvent.keyboard("j{Enter}");
    expect(window.location.pathname).toBe("/sessions/b");
    expect(await screen.findByRole("heading", { name: "Fix CI" })).toBeInTheDocument();
  });

  it("shows a no-match state", async () => {
    mockApi({ "/api/v1/sessions": { sessions } });
    renderApp();
    await screen.findByRole("list", { name: "Sessions" });
    await userEvent.type(screen.getByPlaceholderText(/filter by title/i), "zzz");
    expect(screen.getByRole("heading", { name: /no matching sessions/i })).toBeInTheDocument();
  });
});

describe("Session replay", () => {
  it("renders the timeline and steps with j/k and n", async () => {
    mockApi({
      "/api/v1/sessions/s1/events": { events: sampleEvents(), total: 9, next_offset: null },
      "/api/v1/sessions/s1": session(),
    });
    act(() => navigate("/sessions/s1"));
    renderApp();
    const feed = await screen.findByRole("feed", { name: /session timeline/i });
    const articles = within(feed).getAllByRole("article");
    expect(articles).toHaveLength(5);
    expect(within(feed).getByText("cargo build")).toBeInTheDocument();
    expect(within(feed).getByText("exit 101")).toBeInTheDocument();
    expect(within(feed).getAllByText("best-effort").length).toBeGreaterThan(0);

    await userEvent.keyboard("n");
    // The risky edit (item 3) becomes active.
    expect(articles[2]?.querySelector('[data-severity="high"]')?.className).toContain("ring-primary");
    await userEvent.keyboard("k");
    expect(articles[1]?.firstElementChild?.className).toContain("ring-primary");
  });

  it("follows event pages", async () => {
    const all = sampleEvents();
    const fetchMock = mockApi({
      "/api/v1/sessions/s1/events?limit=50000&offset=0": { events: all.slice(0, 4), total: 9, next_offset: 4 },
      "/api/v1/sessions/s1/events?limit=50000&offset=4": { events: all.slice(4), total: 9, next_offset: null },
      "/api/v1/sessions/s1": session(),
    });
    act(() => navigate("/sessions/s1"));
    renderApp();
    const feed = await screen.findByRole("feed", { name: /session timeline/i });
    expect(within(feed).getAllByRole("article")).toHaveLength(5);
    expect(fetchMock.mock.calls.filter(([u]) => String(u).includes("/events")).length).toBe(2);
  });
});
