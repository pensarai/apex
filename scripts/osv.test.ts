import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  compareVersions,
  directDependencies,
  findingsFromScan,
  ignoredPackagesFrom,
  ignoredVulnsFrom,
  likelyFix,
  nearestFix,
  type OsvScan,
  packageVersions,
  parseJsonWithTrailingCommas,
  severityOf,
  splitBySource,
} from "./osv";

interface Advisory {
  id: string;
  score?: string;
  aliases?: string[];
  fixed?: boolean;
}

const pkg = (name: string, version: string, advisories: Advisory[] = []) => ({
  package: { name, version, ecosystem: "npm" },
  vulnerabilities: advisories.map((a) => ({
    id: a.id,
    summary: `${a.id} summary`,
    affected: [
      {
        package: { name, ecosystem: "npm" },
        ranges: [
          {
            events: (a.fixed === false
              ? [{ introduced: "0" }]
              : [{ introduced: "0" }, { fixed: "9.9.9" }]) as Record<
              string,
              string
            >[],
          },
        ],
      },
    ],
  })),
  groups: advisories.map((a) => ({
    ids: [a.id],
    aliases: a.aliases ?? [],
    max_severity: a.score ?? "",
  })),
});

const scanOf = (...packages: ReturnType<typeof pkg>[]): OsvScan => ({
  results: [{ packages }],
});

describe("severityOf", () => {
  it.each([
    ["9.8", "critical"],
    ["9.0", "critical"],
    ["8.9", "high"],
    ["7.0", "high"],
    ["6.9", "medium"],
    ["4.0", "medium"],
    ["3.9", "low"],
    ["", "unscored"],
    [undefined, "unscored"],
  ])("maps %j to %s", (score, severity) => {
    expect(severityOf(score).severity).toBe(severity);
  });
});

describe("splitBySource", () => {
  const result = (path: string, ...packages: ReturnType<typeof pkg>[]) => ({
    source: { path },
    packages,
  });

  it("splits a combined scan by the path each lockfile was given", () => {
    const [base, head] = splitBySource(
      {
        results: [
          result("/head/bun.lock", pkg("qs", "2.0.0")),
          result("/base/bun.lock", pkg("qs", "1.0.0")),
        ],
      },
      ["/base/bun.lock", "/head/bun.lock"],
    );
    expect([...packageVersions(base)]).toEqual(["qs@1.0.0"]);
    expect([...packageVersions(head)]).toEqual(["qs@2.0.0"]);
  });

  it("matches Windows paths, which osv-scanner reports with forward slashes", () => {
    const [head] = splitBySource(
      { results: [result("C:/src/repo/bun.lock", pkg("qs", "2.0.0"))] },
      ["C:\\src\\repo\\bun.lock"],
    );
    expect([...packageVersions(head)]).toEqual(["qs@2.0.0"]);
  });

  it("fails when a lockfile has no results rather than reading it as clean", () => {
    expect(() =>
      splitBySource(
        { results: [result("/base/bun.lock", pkg("qs", "1.0.0"))] },
        ["/base/bun.lock", "/head/bun.lock"],
      ),
    ).toThrow("no results for /head/bun.lock");
  });

  it("reads a lockfile the caller found empty as no packages", () => {
    const [base, head] = splitBySource(
      { results: [result("/base/bun.lock", pkg("qs", "1.0.0"))] },
      ["/base/bun.lock", "/head/package-lock.json"],
      new Set(["/head/package-lock.json"]),
    );
    expect([...packageVersions(base)]).toEqual(["qs@1.0.0"]);
    expect(head).toEqual({ results: [] });
  });

  it("fails on results from a lockfile it did not ask for", () => {
    expect(() =>
      splitBySource({ results: [result("bun.lock", pkg("qs", "1.0.0"))] }, [
        "bun.lock",
        "/elsewhere/bun.lock",
      ]),
    ).toThrow();
    expect(() =>
      splitBySource(
        {
          results: [
            result("/base/bun.lock", pkg("qs", "1.0.0")),
            result("/head/bun.lock", pkg("qs", "1.0.0")),
            result("/other/bun.lock", pkg("qs", "1.0.0")),
          ],
        },
        ["/base/bun.lock", "/head/bun.lock"],
      ),
    ).toThrow("unexpected source: /other/bun.lock");
  });
});

describe("parseJsonWithTrailingCommas", () => {
  it("drops trailing commas before a closing bracket, at any depth and across lines", () => {
    expect(
      parseJsonWithTrailingCommas('{ "a": [1, 2,], "b": { "c": "d", },\n}'),
    ).toEqual({ a: [1, 2], b: { c: "d" } });
  });

  it("keeps commas, brackets and escaped quotes inside strings", () => {
    expect(
      parseJsonWithTrailingCommas('{ "a": ",}", "b": "x\\",]", }'),
    ).toEqual({ a: ",}", b: 'x",]' });
  });

  it("fails on JSON it cannot read", () => {
    expect(() => parseJsonWithTrailingCommas('{ "a": ')).toThrow(SyntaxError);
  });
});

describe("ignoredPackagesFrom", () => {
  it("reads each npm package osv-scanner 2.7.1 logs as filtered out, scoped names included", () => {
    const log = [
      "Scanned /w/bun.lock file and found 479 packages",
      "Package npm/@babel/code-frame/7.29.0 has been filtered out because: generated code only",
      "Package npm/js-yaml/4.3.2 has been filtered out because: a reason: with colons",
      "Package PyPI/requests/2.0.0 has been filtered out because: not npm",
      "Filtered 3 ignored package/s from the scan.",
      "GHSA-1234 and 1 alias have been filtered out because: unrelated advisory",
    ].join("\n");
    expect(ignoredPackagesFrom(log)).toEqual(
      new Set(["@babel/code-frame@7.29.0", "js-yaml@4.3.2"]),
    );
  });

  it("excuses nothing when the log has no such line", () => {
    expect(ignoredPackagesFrom("")).toEqual(new Set());
    expect(ignoredPackagesFrom(undefined)).toEqual(new Set());
    expect(ignoredPackagesFrom("Package js-yaml was skipped")).toEqual(
      new Set(),
    );
  });
});

describe("ignoredVulnsFrom", () => {
  // The lines osv-scanner 2.7.1 logs; it names the id as the entry spells it.
  const log = [
    "Scanned /w/bun.lock file and found 479 packages",
    "GHSA-25mm-r35j-6hgm and 1 alias have been filtered out because: release-age-wait: a: b",
    "CVE-2026-140252 has been filtered out because: no-fix: x",
    "ghsa-lower-case and 3 aliases have been filtered out because: y",
    "Package npm/js-yaml/4.3.2 has been filtered out because: build-tool: z",
  ].join("\n");

  it("reads each ignored advisory id, and no package line", () => {
    expect(ignoredVulnsFrom(log)).toEqual(
      new Set(["GHSA-25MM-R35J-6HGM", "CVE-2026-140252", "GHSA-LOWER-CASE"]),
    );
    expect(ignoredVulnsFrom(undefined)).toEqual(new Set());
  });
});

describe("nearestFix and compareVersions", () => {
  it("takes the lowest fix above the locked version, across release lines", () => {
    expect(
      nearestFix("6.4.3", ["8.3.3", "8.2.4", "8.1.6", "7.3.7", "6.4.4"]),
    ).toBe("6.4.4");
    expect(nearestFix("7.0.6", ["7.1.0", "6.0.7"])).toBe("7.1.0");
    expect(nearestFix("7.5.24", ["8.0.2", "8.0.0"])).toBe("8.0.0");
  });

  it("has no fix when every fixed version is at or below the locked one", () => {
    expect(nearestFix("2.0.0", ["1.9.9", "2.0.0"])).toBeNull();
    expect(nearestFix("1.0.0", [])).toBeNull();
  });

  it("orders a prerelease before its release and ignores what it cannot read", () => {
    expect(compareVersions("1.0.0-rc.1", "1.0.0")).toBe(-1);
    expect(compareVersions("v1.2.3", "1.2.3")).toBe(0);
    expect(compareVersions("1.2", "1.2.0")).toBeNull();
    expect(nearestFix("1.0.0", ["abc", "1.0.1"])).toBe("1.0.1");
  });

  it("orders prerelease identifiers per semver: numbers by value, before text", () => {
    const sorted = [
      "1.10.0",
      "1.2.0",
      "1.2.0-beta.2",
      "1.2.0-beta.10",
      "1.2.0-beta",
      "1.2.0-1",
      "1.2.0-alpha",
      "0.9.9",
    ].sort((a, b) => compareVersions(a, b) ?? 0);
    expect(sorted).toEqual([
      "0.9.9",
      "1.2.0-1",
      "1.2.0-alpha",
      "1.2.0-beta",
      "1.2.0-beta.2",
      "1.2.0-beta.10",
      "1.2.0",
      "1.10.0",
    ]);
  });

  it('keeps a prerelease fix above a lower prerelease, so the fix is not "accept"', () => {
    expect(nearestFix("2.0.0-beta.2", ["2.0.0-beta.10"])).toBe("2.0.0-beta.10");
    const scan = scanOf(
      pkg("a", "2.0.0-beta.2", [{ id: "GHSA-1", score: "8" }]),
    );
    scan.results![0]!.packages![0]!.vulnerabilities![0]!.affected![0]!
      .ranges![0]!.events = [{ introduced: "0" }, { fixed: "2.0.0-beta.10" }];
    const [finding] = findingsFromScan(scan);
    expect(finding!.fixedIn).toBe("2.0.0-beta.10");
    expect(likelyFix(finding!, true)).toBe("upgrade");
  });
});

describe("likelyFix", () => {
  const [base] = findingsFromScan(
    scanOf(pkg("a", "1.2.3", [{ id: "GHSA-1", score: "8" }])),
  );
  const f = (overrides: object) => ({ ...base!, ...overrides });

  it.each([
    ["malware", f({ malware: true }), true, "remove"],
    [
      "no fixed version anywhere",
      f({ fixAvailable: false, fixedIn: null }),
      true,
      "no-fix",
    ],
    ["no fix above the locked version", f({ fixedIn: null }), true, "accept"],
    ["a new major", f({ fixedIn: "2.0.0" }), true, "major-bump"],
    [
      "a new 0.x minor",
      f({ version: "0.3.1", fixedIn: "0.4.0" }),
      false,
      "major-bump",
    ],
    ["a direct dependency", f({ fixedIn: "1.2.4" }), true, "upgrade"],
    ["a transitive dependency", f({ fixedIn: "1.3.0" }), false, "override"],
  ])("%s", (_, finding, direct, fix) => {
    expect(likelyFix(finding, direct)).toBe(fix);
  });
});

describe("directDependencies", () => {
  it("reads every workspace of a bun.lock", () => {
    const lock = `{
      "lockfileVersion": 1,
      "workspaces": {
        "": { "name": "root", "dependencies": { "tar": "7.5.24" }, "devDependencies": { "vitest": "4.1.12", }, },
        "packages/x": { "name": "x", "optionalDependencies": { "esbuild": "0.25.0" } },
      },
      "packages": {
        "esbuild": ["esbuild@0.25.0", "", {}, "sha512-e"],
        "tar": ["tar@7.5.24", "", {}, "sha512-t"],
        "vitest": ["vitest@4.1.12", "", { "dependencies": { "tar": "7.5.13" } }, "sha512-v"],
        "vitest/tar": ["tar@7.5.13", "", {}, "sha512-n"],
      },
    }`;
    expect([...directDependencies("bun.lock", lock)!].sort()).toEqual([
      "esbuild@0.25.0",
      "tar@7.5.24",
      "vitest@4.1.12",
    ]);
  });

  it("reads a bun.lock workspace's own copy over the hoisted one", () => {
    const lock = `{
      "workspaces": {
        "": { "name": "root", "dependencies": { "tar": "7.5.24" } },
        "packages/x": { "name": "@scope/x", "dependencies": { "tar": "6.2.1" } },
      },
      "packages": {
        "tar": ["tar@7.5.24", "", {}, "sha512-t"],
        "@scope/x/tar": ["tar@6.2.1", "", {}, "sha512-x"],
        "@scope/x": ["@scope/x@workspace:packages/x"],
      },
    }`;
    expect([...directDependencies("bun.lock", lock)!].sort()).toEqual([
      "tar@6.2.1",
      "tar@7.5.24",
    ]);
  });

  it("reads the root and workspace entries of a package-lock.json", () => {
    const lock = JSON.stringify({
      packages: {
        "": { dependencies: { "camoufox-js": "0.13.0" } },
        "packages/w": { devDependencies: { typescript: "5.9.3" } },
        "node_modules/camoufox-js": {
          version: "0.13.0",
          dependencies: { tar: "^7" },
        },
        "node_modules/typescript": { version: "5.9.3" },
        "packages/w/node_modules/typescript": { version: "5.8.2" },
        "node_modules/camoufox-js/node_modules/tar": { version: "7.5.13" },
      },
    });
    expect([...directDependencies("package-lock.json", lock)!].sort()).toEqual([
      "camoufox-js@0.13.0",
      "typescript@5.8.2",
    ]);
  });

  it("reads npm v1 direct dependencies from the manifest and hoisted versions", () => {
    const lock = JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        direct: { version: "1.2.3" },
        transitive: { version: "2.0.0" },
      },
    });
    expect(
      directDependencies("package-lock.json", lock, {
        dependencies: { direct: "^1.0.0" },
        optionalDependencies: { missing: "^1.0.0" },
      }),
    ).toEqual(new Set(["direct@1.2.3"]));
    expect(directDependencies("package-lock.json", lock, {})).toEqual(
      new Set(),
    );
    expect(directDependencies("package-lock.json", lock)).toBeNull();
  });
});

describe("osv.ts imports", () => {
  // CI runs scripts/osv-gate.ts without `bun install`.
  it("imports only Node built-ins", () => {
    const source = readFileSync(new URL("./osv.ts", import.meta.url), "utf8");
    const specifiers = [...source.matchAll(/\bfrom\s+'([^']+)'/g)].map(
      (m) => m[1],
    );
    expect(specifiers.length).toBeGreaterThan(0);
    expect(specifiers.filter((s) => !s!.startsWith("node:"))).toEqual([]);
  });
});
