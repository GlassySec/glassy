// Starts `helmlock up` on a free port with a throwaway data dir and a copy of
// the synthetic transcript fixtures, and hands the sign-in URL to the tests.
import { spawn } from "node:child_process";
import { cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export default async function globalSetup() {
  const repo = fileURLToPath(new URL("../..", import.meta.url));
  const bin =
    process.env.HELMLOCK_BIN ??
    join(process.env.CARGO_TARGET_DIR ?? join(repo, "target"), "debug", process.platform === "win32" ? "helmlock.exe" : "helmlock");
  const work = mkdtempSync(join(tmpdir(), "helmlock-e2e-"));
  const claudeDir = join(work, "claude");
  cpSync(join(repo, "crates/ingest/tests/fixtures/projects"), join(claudeDir, "projects"), { recursive: true });

  const child = spawn(bin, ["up", "--port", "0", "--no-open"], {
    env: { ...process.env, HELMLOCK_DATA_DIR: join(work, "data"), HELMLOCK_CLAUDE_DIR: claudeDir, HELMLOCK_LOG: "warn" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const url = await new Promise<string>((ok, fail) => {
    let out = "";
    const timer = setTimeout(() => fail(new Error(`helmlock printed no sign-in link:\n${out}`)), 60_000);
    const onData = (d: Buffer) => {
      out += d.toString();
      const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/auth\?t=[0-9a-f]+/);
      if (m) {
        clearTimeout(timer);
        ok(m[0]);
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => fail(new Error(`helmlock exited early (${code}):\n${out}`)));
  });
  process.env.HELMLOCK_E2E_LOGIN = url;
  process.env.HELMLOCK_E2E_BASE = url.replace(/\/auth\?.*$/, "");
  process.env.HELMLOCK_E2E_PROJECTS = join(claudeDir, "projects");

  return async () => {
    child.kill();
    rmSync(work, { recursive: true, force: true });
  };
}
