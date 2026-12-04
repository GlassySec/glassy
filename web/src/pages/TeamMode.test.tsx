import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/App";
import { makeQueryClient } from "@/lib/queryClient";
import { navigate } from "@/lib/router";

const SESSION = {
  agent: "claude-code",
  project_path: "/tmp/demo",
  git_branch: null,
  started_at: 1,
  ended_at: 2,
  models: [],
  tokens: { input: 0, output: 0, cache_read: 0, cache_creation: 0 },
  cost_usd: null,
  action_count: 0,
  files_changed: 0,
  event_count: 0,
  risk_max: "none",
  risk_counts: null,
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A fake team server with two orgs; `role` is the user's role in "acme". */
function fakeTeam(role: "admin" | "member") {
  let signedIn = false;
  let org: string | null = null;
  let revoked = false;
  const me = () => ({
    user: { id: "u_1", email: "dev@example.test", display_name: "Dev" },
    orgs: [
      { org_id: "acme", org_name: "Acme", role },
      { org_id: "beta", org_name: "Beta", role: "member" },
    ],
    org,
  });
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/api/v1/me") return signedIn ? json(200, me()) : json(401, { error: "unauthorized" });
    if (url === "/api/v1/login") {
      signedIn = true;
      return json(200, { user: me().user, orgs: me().orgs });
    }
    if (url === "/api/v1/logout") {
      signedIn = false;
      return new Response(null, { status: 204 });
    }
    if (url.startsWith("/api/v1/orgs/")) {
      org = url.split("/")[4] ?? null;
      return new Response(null, { status: 204 });
    }
    if (url === "/api/v1/devices")
      return json(200, {
        devices: [
          { id: "d_1", org_id: "acme", name: "work laptop", created_at: 1, last_seen_at: null, revoked_at: revoked ? 2 : null },
        ],
      });
    if (url === "/api/v1/devices/d_1/revoke" && init?.method === "POST") {
      revoked = true;
      return new Response(null, { status: 204 });
    }
    if (url === "/api/v1/team/directory")
      return json(200, {
        members: [
          { user_id: "u_1", display_name: "Dev One", email: "dev@example.test", role },
          { user_id: "u_2", display_name: "Dev Two", email: "two@example.test", role: "member" },
        ],
        projects: [],
      });
    if (url.startsWith("/api/v1/sessions"))
      return json(200, {
        sessions: [
          { ...SESSION, id: "s1", title: "First task", user_id: "u_1" },
          { ...SESSION, id: "s2", title: "Second task", user_id: "u_2" },
        ],
      });
    return json(404, { error: "not found" });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("team mode", () => {
  it("signs in, picks an organization, and shows team navigation", async () => {
    fakeTeam("admin");
    navigate("/sessions");
    render(<App client={makeQueryClient()} />);

    await screen.findByRole("form", { name: "Sign in" });
    await userEvent.type(screen.getByPlaceholderText("Email"), "dev@example.test");
    await userEvent.type(screen.getByPlaceholderText("Password"), "a long enough password");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));

    await screen.findByText("Choose an organization");
    await userEvent.click(screen.getByRole("button", { name: /Acme/ }));

    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).getByText("Computers")).toBeInTheDocument();
    expect(within(nav).getByText("Access log")).toBeInTheDocument();
    expect(screen.getByText("dev@example.test")).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Organization" })).toBeInTheDocument();
  });

  it("lists and revokes computers; members don't get the access log", async () => {
    const fetchMock = fakeTeam("member");
    await fetchMock("/api/v1/login", { method: "POST" });
    await fetchMock("/api/v1/orgs/acme/select", { method: "POST" });
    navigate("/devices");
    render(<App client={makeQueryClient()} />);

    const table = await screen.findByRole("table", { name: "Connected computers" });
    expect(within(table).getByText("work laptop")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).queryByText("Access log")).toBeNull();
    await userEvent.click(within(table).getByRole("button", { name: "Revoke" }));
    expect(await within(table).findByText("revoked")).toBeInTheDocument();
  });
});

describe("team sessions", () => {
  it("shows who each session belongs to and filters by developer", async () => {
    const fetchMock = fakeTeam("admin");
    await fetchMock("/api/v1/login", { method: "POST" });
    await fetchMock("/api/v1/orgs/acme/select", { method: "POST" });
    navigate("/sessions");
    render(<App client={makeQueryClient()} />);

    const list = await screen.findByRole("list", { name: "Sessions" });
    expect(await within(list).findByText("Dev Two")).toBeInTheDocument();
    expect(within(list).getAllByRole("listitem")).toHaveLength(2);
    await userEvent.selectOptions(screen.getByRole("combobox", { name: "Developer" }), "u_2");
    expect(within(list).getAllByRole("listitem")).toHaveLength(1);
    expect(within(list).getByText("Second task")).toBeInTheDocument();
  });
});
