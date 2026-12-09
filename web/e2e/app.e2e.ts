import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

import { expect, test, type Page } from "@playwright/test";

const login = () => process.env.GLASSBOX_E2E_LOGIN ?? "";
const base = () => process.env.GLASSBOX_E2E_BASE ?? "";

/** Fail the test on any CSP violation or console error. */
function watchForProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(m.text());
  });
  page.on("pageerror", (e) => problems.push(e.message));
  return problems;
}

test.beforeEach(async ({ page }) => {
  await page.goto(login());
  await expect(page).toHaveURL(`${base()}/`);
  // The home screen is the security overview; the tests below start from
  // the sessions list, one click away.
  await expect(page.getByRole("heading", { name: "Security overview" })).toBeVisible();
  await expect(page.getByLabel(/^Log integrity: (Intact|…)$/)).toBeVisible();
  await page.getByRole("link", { name: "Sessions", exact: true }).click();
  await expect(page).toHaveURL(`${base()}/sessions`);
});

test("sign-in, sessions list and replay", async ({ page }) => {
  const problems = watchForProblems(page);
  await expect(page.getByRole("list", { name: "Sessions" })).toBeVisible();
  await expect(page.getByText("Fix the failing build")).toBeVisible();
  await page.getByText("Fix the failing build").click();
  const feed = page.getByRole("feed", { name: /session timeline/i });
  await expect(feed.getByText("exit 101")).toBeVisible();
  await expect(feed.getByText("best-effort").first()).toBeVisible();
  await expect(page.getByLabel("Risk findings").first()).toBeVisible();
  // j/k keyboard navigation moves the active card.
  await page.keyboard.press("j");
  await expect(feed.getByRole("article").first().locator(":scope > div")).toHaveClass(/ring-primary/);
  expect(problems).toEqual([]);
});

test("the token leaves the address bar and other hosts are refused", async ({ page, request }) => {
  expect(page.url()).not.toContain("t=");
  const res = await request.get(`${base()}/api/v1/sessions`, { headers: { Host: "evil.example" } });
  expect(res.status()).toBe(403);
});

test("search highlights matches and links to the event", async ({ page }) => {
  const problems = watchForProblems(page);
  await page.getByRole("link", { name: "Search" }).click();
  // By its label, not its placeholder: the redesign reworded the
  // placeholder and this test timed out on CI.
  await page.getByLabel("Search all sessions").fill('"cannot find"');
  const results = page.getByRole("list", { name: "Search results" });
  await expect(results.locator("mark")).toHaveText(/cannot find/i);
  await results.getByRole("link").first().click();
  await expect(page).toHaveURL(/\/sessions\/sess-normal\?event=/);
  expect(problems).toEqual([]);
});

test("the HTML export opens offline with no CSP violations", async ({ page, context }, info) => {
  await page.getByText("Fix the failing build").click();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("link", { name: "HTML" }).click(),
  ]);
  const file = join(info.outputDir, "export.html");
  await download.saveAs(file);
  expect(readFileSync(file, "utf8")).toContain("default-src 'none'");

  // Opened as a local file: no server, no network.
  const offline = await context.newPage();
  const problems = watchForProblems(offline);
  const requests: string[] = [];
  offline.on("request", (r) => {
    if (!r.url().startsWith("file:")) requests.push(r.url());
  });
  await offline.goto(`file://${file}`);
  await expect(offline.getByRole("heading", { name: "Fix the failing build" })).toBeVisible();
  await expect(offline.getByText("exit 101")).toBeVisible();
  expect(problems).toEqual([]);
  expect(requests).toEqual([]);
});

test("new activity appears live without reloading", async ({ page }) => {
  await expect(page.getByText("Live", { exact: true })).toBeVisible();
  appendFileSync(
    join(process.env.GLASSBOX_E2E_PROJECTS ?? "", "-tmp-demo", "sess-e2e-live.jsonl"),
    JSON.stringify({
      type: "ai-title",
      aiTitle: "Appeared live",
      sessionId: "sess-e2e-live",
    }) +
      "\n" +
      JSON.stringify({
        type: "user",
        uuid: "e2e-1",
        sessionId: "sess-e2e-live",
        timestamp: "2026-03-05T00:00:00Z",
        cwd: "/tmp/demo",
        message: { content: "hello from the e2e test" },
      }) +
      "\n",
  );
  await expect(page.getByText("Appeared live")).toBeVisible({ timeout: 20_000 });
});
