import { describe, expect, it } from "vitest";

import { formatCost, formatDuration, formatTokens, projectName, shortModel } from "@/lib/format";
import { matchPath } from "@/lib/router";

describe("matchPath", () => {
  it("extracts and decodes params", () => {
    expect(matchPath("/sessions/:id", "/sessions/a%2Fb")).toEqual({ id: "a/b" });
    expect(matchPath("/sessions/:id", "/sessions")).toBeNull();
    expect(matchPath("/sessions/:id", "/other/x")).toBeNull();
    expect(matchPath("/sessions/:id", "/sessions/%E0%A4%A")).toBeNull();
  });
});

describe("format", () => {
  it("formats durations, tokens, costs, names", () => {
    expect(formatDuration(450)).toBe("450ms");
    expect(formatDuration(65_000)).toBe("1m 5s");
    expect(formatDuration(3_720_000)).toBe("1h 2m");
    expect(formatDuration(null)).toBe("—");
    expect(formatTokens(1500)).toBe("1.5k");
    expect(formatTokens(2_500_000)).toBe("2.5M");
    expect(formatCost(0.004)).toBe("<$0.01");
    expect(formatCost(1.5)).toBe("$1.50");
    expect(projectName("C:\\work\\demo")).toBe("demo");
    expect(projectName("/tmp/demo/")).toBe("demo");
    expect(shortModel("claude-sonnet-4-5-20250929")).toBe("sonnet-4-5");
  });
});
