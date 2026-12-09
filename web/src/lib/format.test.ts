import { describe, expect, it } from "vitest";

import { noun, plural, splitProjectPath, tildePath } from "@/lib/format";

describe("plural", () => {
  it("uses the singular for exactly one and the plural otherwise", () => {
    expect(plural(1, "session")).toBe("1 session");
    expect(plural(0, "session")).toBe("0 sessions");
    expect(plural(2, "use")).toBe("2 uses");
  });

  it("takes an irregular plural", () => {
    expect(plural(1, "match", "matches")).toBe("1 match");
    expect(plural(3, "match", "matches")).toBe("3 matches");
  });

  it("groups large numbers the way the locale does", () => {
    expect(plural(1234, "event")).toBe(`${(1234).toLocaleString()} events`);
  });

  it("gives just the noun when the number is formatted elsewhere", () => {
    expect(noun(1, "token")).toBe("token");
    expect(noun(1500, "token")).toBe("tokens");
  });
});

describe("splitProjectPath", () => {
  const roots = ["/work/api", "/work/api/packages/web", "/work/apiary", "C:\\code\\tool"];

  it("uses the longest project root that contains the path", () => {
    expect(splitProjectPath("/work/api/src/main.rs", roots)).toEqual({ project: "api", rel: "src/main.rs" });
    expect(splitProjectPath("/work/api/packages/web/index.ts", roots)).toEqual({ project: "web", rel: "index.ts" });
  });

  it("matches whole path segments only", () => {
    expect(splitProjectPath("/work/apiary/hive.rs", roots)).toEqual({ project: "apiary", rel: "hive.rs" });
    expect(splitProjectPath("/work/apix/a.rs", roots)).toEqual({ project: null, rel: "/work/apix/a.rs" });
  });

  it("keeps paths outside every project whole, and handles Windows paths", () => {
    expect(splitProjectPath("/home/dev/.ssh/id_rsa", roots)).toEqual({ project: null, rel: "/home/dev/.ssh/id_rsa" });
    expect(splitProjectPath("C:\\code\\tool\\src\\lib.rs", roots)).toEqual({ project: "tool", rel: "src\\lib.rs" });
  });
});

describe("tildePath", () => {
  it("shortens paths under a home directory", () => {
    expect(tildePath("/home/dev/.bashrc")).toBe("~/.bashrc");
    expect(tildePath("/Users/<you>/.ssh/id_rsa")).toBe("~/.ssh/id_rsa");
    expect(tildePath("/root/.profile")).toBe("~/.profile");
    expect(tildePath("C:\\Users\\<you>\\.gitconfig")).toBe("~/.gitconfig");
    expect(tildePath("/home/dev")).toBe("~");
  });

  it("leaves other paths alone", () => {
    expect(tildePath("/etc/hosts")).toBe("/etc/hosts");
    expect(tildePath("/home")).toBe("/home");
    expect(tildePath("/rootfs/a")).toBe("/rootfs/a");
  });
});
