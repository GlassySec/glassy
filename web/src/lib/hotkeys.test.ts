import { describe, expect, it } from "vitest";

import { isApplePlatform, modKey } from "@/lib/hotkeys";

describe("modKey", () => {
  it("shows ⌘ on Apple platforms", () => {
    expect(modKey("K", { platform: "MacIntel" })).toBe("⌘K");
    expect(modKey("K", { platform: "iPad" })).toBe("⌘K");
    expect(modKey("K", { platform: "", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)" })).toBe("⌘K");
  });

  it("shows Ctrl everywhere else", () => {
    expect(modKey("K", { platform: "Win32" })).toBe("Ctrl K");
    expect(modKey("K", { platform: "Linux x86_64" })).toBe("Ctrl K");
    expect(isApplePlatform({ platform: "", userAgent: "" })).toBe(false);
  });
});
