import { describe, expect, it } from "vitest";
import { escapingImports } from "./check-src-imports";

describe("escapingImports", () => {
  const file = "src/core/agents/offSecAgent/tools/sandboxPlaywright.ts";

  it("names every import form that leaves src/", () => {
    expect(
      escapingImports(
        file,
        [
          'import a from "../../../../../scripts/offsec-sandbox/package.json";',
          'export * from "../../../../../bun.lock";',
          'const b = await import("../../../../../scripts/x");',
          'const c = require("/etc/passwd");',
        ].join("\n"),
      ),
    ).toEqual([
      "../../../../../scripts/offsec-sandbox/package.json",
      "../../../../../bun.lock",
      "../../../../../scripts/x",
      "/etc/passwd",
    ]);
  });

  it("allows packages and paths that stay in src/", () => {
    expect(
      escapingImports(
        file,
        [
          'import a from "./offsec-sandbox/package.json";',
          'import b from "../../../tools/backends/policy";',
          'import c from "../../../../index";',
          'import d from "node:fs";',
          'import g from "../../../../../package.json";',
          'import e from "zod";',
        ].join("\n"),
      ),
    ).toEqual([]);
  });
});
