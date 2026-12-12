// The offline verifier page (crates/verify/verify.html, Phase C, C9) checks
// the same committed fixture the Rust verifier checks, and catches
// tampering. Its script runs in a VM context with Node's WebCrypto (Ed25519, SHA-256).
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { webcrypto } from "node:crypto";
import { createContext, runInContext } from "node:vm";
import { beforeAll, describe, expect, it } from "vitest";

type Verify = (bundle: unknown) => Promise<{ records: number; signedReceipts: number }>;

// Tests run from web/; the repository root is one level up.
const root = resolve(process.cwd(), "..");
const html = readFileSync(join(root, "crates/verify/verify.html"), "utf8");
const fixture = readFileSync(join(root, "crates/verify/tests/fixtures/sample-bundle.json"), "utf8");
// Exported before the rename (format "glassbox-evidence"): must keep verifying.
const legacy = readFileSync(join(root, "crates/verify/tests/fixtures/legacy-glassbox-bundle.json"), "utf8");

let verify: Verify;

beforeAll(() => {
  const script = html.slice(html.indexOf("<script>") + "<script>".length, html.indexOf("</script>"));
  // A context of its own: only what the page would have.
  const ctx = createContext({ crypto: webcrypto, TextEncoder, Uint8Array, Array, Map, Set, JSON, Error });
  runInContext(script, ctx);
  verify = (ctx as unknown as { helmlockVerify: Verify }).helmlockVerify;
});

describe("verify.html", () => {
  it("verifies the exported bundle", async () => {
    const r = await verify(JSON.parse(fixture));
    expect(r.records).toBeGreaterThan(0);
    expect(r.signedReceipts).toBeGreaterThan(0);
  });

  it("verifies bundles exported before the rename", async () => {
    expect(JSON.parse(legacy).manifest.format).toBe("glassbox-evidence");
    const r = await verify(JSON.parse(legacy));
    expect(r.records).toBeGreaterThan(0);
  });

  it("refuses tampered bundles", async () => {
    const edited = JSON.parse(fixture);
    edited.events = [];
    await expect(verify(edited)).rejects.toThrow(/changed after signing/);
    const resigned = JSON.parse(fixture);
    resigned.manifest.chain.last_seq += 1;
    await expect(verify(resigned)).rejects.toThrow(/signature is invalid/);
    await expect(verify({ manifest: { format: "other" } })).rejects.toThrow(/not a helmlock/);
  });
});
