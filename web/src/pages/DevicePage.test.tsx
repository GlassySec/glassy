import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/App";
import { makeQueryClient } from "@/lib/queryClient";
import { navigate } from "@/lib/router";

const ME = {
  user: { id: "u_1", email: "dev@example.test", display_name: "Dev" },
  orgs: [{ org_id: "acme", org_name: "Acme", role: "member" }],
  org: "acme",
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A tiny fake team server. */
function fakeServer(opts: { signedIn: boolean }) {
  let signedIn = opts.signedIn;
  const calls: { method: string; url: string; body: unknown }[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const body: unknown = init?.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    if (url === "/api/v1/me") return signedIn ? json(200, ME) : json(401, { error: "unauthorized" });
    if (url === "/api/v1/login") {
      const ok = (body as { password: string }).password === "a long enough password";
      if (ok) signedIn = true;
      return ok ? json(200, { user: ME.user, orgs: ME.orgs }) : json(401, { error: "wrong" });
    }
    if (url.startsWith("/api/v1/device/pending?code=BCDF-GHJK")) return json(200, { device_name: "<b>laptop</b>" });
    if (url.startsWith("/api/v1/device/pending")) return json(404, { error: "no such code" });
    if (url === "/api/v1/device/approve") return new Response(null, { status: 204 });
    return json(404, { error: "not found" });
  });
  vi.stubGlobal("fetch", fetchMock);
  return calls;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("device approval page", () => {
  it("signs in, shows the waiting computer as text, and approves the code", async () => {
    const calls = fakeServer({ signedIn: false });
    navigate("/device?code=BCDF-GHJK");
    const { container } = render(<App client={makeQueryClient()} />);

    const form = await screen.findByRole("form", { name: "Sign in" });
    await userEvent.type(screen.getByPlaceholderText("Email"), "dev@example.test");
    await userEvent.type(screen.getByPlaceholderText("Password"), "wrong password");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Wrong email or password.")).toBeTruthy();
    expect(form).toBeTruthy();

    await userEvent.clear(screen.getByPlaceholderText("Password"));
    await userEvent.type(screen.getByPlaceholderText("Password"), "a long enough password");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));

    // The device name is untrusted input: shown as text, never as HTML.
    expect(await screen.findByText("<b>laptop</b>")).toBeTruthy();
    expect(container.querySelector("b")).toBeNull();

    await userEvent.click(screen.getByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/Approved\./)).toBeTruthy();
    const approve = calls.find((c) => c.url === "/api/v1/device/approve");
    expect(approve?.method).toBe("POST");
    expect(approve?.body).toEqual({ user_code: "BCDF-GHJK", approve: true });
  });

  it("explains an unknown code and keeps the buttons disabled", async () => {
    fakeServer({ signedIn: true });
    navigate("/device?code=ZZZZ-ZZZZ");
    render(<App client={makeQueryClient()} />);
    expect(await screen.findByText(/No computer is waiting with that code/)).toBeTruthy();
    expect((screen.getByRole("button", { name: "Approve" }) as HTMLButtonElement).disabled).toBe(true);
    await waitFor(() => expect((screen.getByRole("button", { name: "Deny" }) as HTMLButtonElement).disabled).toBe(true));
  });
});
