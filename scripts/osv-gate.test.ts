import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  type Coverage,
  compareScans,
  compareVersions,
  directDependencies,
  exceptionFormatProblems,
  findingsFromScan,
  fullScanExceptionProblems,
  fullScanFindings,
  GATED_LOCKFILES,
  ignoredPackagesFrom,
  ignoredVulnsFrom,
  invalidExceptions,
  likelyFix,
  lockedPackages,
  lookupLicenses,
  nearestFix,
  type OsvScan,
  packageVersions,
  parseJsonWithTrailingCommas,
  parseOsvConfig,
  REDACTED_DETAIL,
  renderFullSummary,
  renderRedactedFullSummary,
  renderSummary,
  scanAndCompare,
  severityOf,
  splitBySource,
  staleExceptions,
  unreadPackages,
} from "./osv-gate";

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

describe("compareScans", () => {
  it("blocks a critical or high advisory the PR introduces", () => {
    const base = scanOf(pkg("left-pad", "1.0.0"));
    const head = scanOf(
      pkg("left-pad", "1.0.0"),
      pkg("evil", "2.0.0", [{ id: "GHSA-crit", score: "9.8" }]),
      pkg("meh", "1.0.0", [{ id: "GHSA-high", score: "7.5", fixed: false }]),
    );
    const result = compareScans(base, head);
    expect(result.blocking.map((f) => f.id).sort()).toEqual([
      "GHSA-crit",
      "GHSA-high",
    ]);
    expect(result.addedPackages).toEqual(["evil@2.0.0", "meh@1.0.0"]);
  });

  it("blocks malware whatever its severity", () => {
    const head = scanOf(
      pkg("typo-squat", "1.0.0", [{ id: "MAL-2026-1", score: "" }]),
    );
    const result = compareScans(scanOf(), head);
    expect(result.blocking.map((f) => f.id)).toEqual(["MAL-2026-1"]);
    expect(result.warnings).toEqual([]);
  });

  it("treats a malware alias as malware", () => {
    const head = scanOf(
      pkg("x", "1.0.0", [
        { id: "GHSA-abc", score: "5.0", aliases: ["MAL-2026-2"] },
      ]),
    );
    expect(compareScans(scanOf(), head).blocking).toHaveLength(1);
  });

  it("does not block an advisory already on that package in the base", () => {
    const base = scanOf(
      pkg("undici", "6.25.0", [{ id: "GHSA-old", score: "7.5" }]),
    );
    const head = scanOf(
      pkg("undici", "6.25.1", [{ id: "GHSA-old", score: "7.5" }]),
    );
    const result = compareScans(base, head);
    expect(result.blocking).toEqual([]);
    expect(result.existing.map((f) => f.id)).toEqual(["GHSA-old"]);
  });

  it("matches the same advisory when its group ids change between scans", () => {
    const base = scanOf(
      pkg("qs", "6.0.0", [
        { id: "CVE-2026-1", score: "7.5", aliases: ["GHSA-qs"] },
      ]),
    );
    const head = scanOf(pkg("qs", "6.0.1", [{ id: "GHSA-qs", score: "7.5" }]));
    const result = compareScans(base, head);
    expect(result.blocking).toEqual([]);
    expect(result.existing.map((f) => f.id)).toEqual(["GHSA-qs"]);
  });

  it("blocks a known advisory when it arrives on a package that did not have it", () => {
    const base = scanOf(
      pkg("a", "1.0.0", [{ id: "GHSA-shared", score: "8.0" }]),
    );
    const head = scanOf(
      pkg("a", "1.0.0", [{ id: "GHSA-shared", score: "8.0" }]),
      pkg("b", "1.0.0", [{ id: "GHSA-shared", score: "8.0" }]),
    );
    expect(compareScans(base, head).blocking.map((f) => f.pkg)).toEqual(["b"]);
  });

  it("warns on an unscored advisory and passes medium and low", () => {
    const head = scanOf(
      pkg("x", "1.0.0", [{ id: "GHSA-none" }]),
      pkg("y", "1.0.0", [{ id: "GHSA-med", score: "5.3" }]),
      pkg("z", "1.0.0", [{ id: "GHSA-low", score: "2.0" }]),
    );
    const result = compareScans(scanOf(), head);
    expect(result.blocking).toEqual([]);
    expect(result.warnings.map((f) => f.id)).toEqual(["GHSA-none"]);
    expect(result.introduced).toHaveLength(3);
  });

  it("records whether a fix exists", () => {
    const findings = findingsFromScan(
      scanOf(
        pkg("a", "1.0.0", [
          { id: "GHSA-fix", score: "8" },
          { id: "GHSA-nofix", score: "8", fixed: false },
        ]),
      ),
    );
    expect(findings.map((f) => [f.id, f.fixAvailable])).toEqual([
      ["GHSA-fix", true],
      ["GHSA-nofix", false],
    ]);
  });

  it("blocks a second affected version added beside one already there", () => {
    const base = scanOf(pkg("qs", "1.0.0", [{ id: "GHSA-qs", score: "7.5" }]));
    const head = scanOf(
      pkg("qs", "1.0.0", [{ id: "GHSA-qs", score: "7.5" }]),
      pkg("qs", "2.0.0", [{ id: "GHSA-qs", score: "7.5" }]),
    );
    const result = compareScans(base, head);
    expect(result.blocking.map((f) => f.version)).toEqual(["2.0.0"]);
    expect(result.existing.map((f) => f.version)).toEqual(["1.0.0"]);
  });

  it("lets an affected version replace one the PR removed", () => {
    const base = scanOf(
      pkg("qs", "1.0.0", [{ id: "GHSA-qs", score: "7.5" }]),
      pkg("qs", "2.0.0", [{ id: "GHSA-qs", score: "7.5" }]),
    );
    const head = scanOf(
      pkg("qs", "2.0.0", [{ id: "GHSA-qs", score: "7.5" }]),
      pkg("qs", "3.0.0", [{ id: "GHSA-qs", score: "7.5" }]),
    );
    expect(compareScans(base, head).blocking).toEqual([]);
  });

  it("blocks a downgrade to an older version with the same advisory", () => {
    const base = scanOf(
      pkg("undici", "6.25.1", [{ id: "GHSA-old", score: "7.5" }]),
    );
    const head = scanOf(
      pkg("undici", "6.25.0", [{ id: "GHSA-old", score: "7.5" }]),
    );
    expect(compareScans(base, head).blocking.map((f) => f.id)).toEqual([
      "GHSA-old",
    ]);
  });

  it("passes an upgrade that still carries the advisory", () => {
    const base = scanOf(pkg("a", "1.0.0", [{ id: "GHSA-a", score: "7.5" }]));
    const head = scanOf(pkg("a", "1.1.0", [{ id: "GHSA-a", score: "7.5" }]));
    const result = compareScans(base, head);
    expect(result.blocking).toEqual([]);
    expect(result.existing.map((f) => f.version)).toEqual(["1.1.0"]);
  });

  it("blocks only the downgrade when an upgrade and a downgrade replace two versions", () => {
    const advisory = [{ id: "GHSA-a", score: "7.5" }];
    const base = scanOf(
      pkg("a", "1.0.0", advisory),
      pkg("a", "2.0.0", advisory),
    );
    const head = scanOf(
      pkg("a", "1.1.0", advisory),
      pkg("a", "0.9.0", advisory),
    );
    const result = compareScans(base, head);
    expect(result.blocking.map((f) => f.version)).toEqual(["0.9.0"]);
    expect(result.existing.map((f) => f.version)).toEqual(["1.1.0"]);
  });

  it("blocks an added version left over when fewer versions were removed", () => {
    const advisory = [{ id: "GHSA-a", score: "7.5" }];
    const base = scanOf(pkg("a", "1.0.0", advisory));
    const head = scanOf(
      pkg("a", "1.2.0", advisory),
      pkg("a", "1.1.0", advisory),
    );
    const result = compareScans(base, head);
    expect(result.blocking.map((f) => f.version)).toEqual(["1.2.0"]);
    expect(result.existing.map((f) => f.version)).toEqual(["1.1.0"]);
  });

  it("passes an upgrade when more versions were removed than added", () => {
    const advisory = [{ id: "GHSA-a", score: "7.5" }];
    const base = scanOf(
      pkg("a", "1.0.0", advisory),
      pkg("a", "2.0.0", advisory),
    );
    const head = scanOf(pkg("a", "1.5.0", advisory));
    expect(compareScans(base, head).blocking).toEqual([]);
  });

  it("orders versions numerically, not as text", () => {
    const base = scanOf(pkg("a", "1.9.0", [{ id: "GHSA-a", score: "7.5" }]));
    const head = scanOf(pkg("a", "1.10.0", [{ id: "GHSA-a", score: "7.5" }]));
    expect(compareScans(base, head).blocking).toEqual([]);
  });

  it("blocks a replacement version it cannot order", () => {
    const base = scanOf(pkg("a", "1.9.0", [{ id: "GHSA-a", score: "7.5" }]));
    const head = scanOf(
      pkg("a", "git-abc123", [{ id: "GHSA-a", score: "7.5" }]),
    );
    expect(compareScans(base, head).blocking.map((f) => f.version)).toEqual([
      "git-abc123",
    ]);
  });

  it("reads the fix from the reported package only", () => {
    const scan = scanOf(
      pkg("a", "1.0.0", [{ id: "GHSA-multi", score: "8", fixed: false }]),
    );
    scan.results![0]!.packages![0]!.vulnerabilities![0]!.affected!.push({
      package: { name: "other", ecosystem: "npm" },
      ranges: [{ events: [{ introduced: "0" }, { fixed: "2.0.0" }] }],
    });
    expect(findingsFromScan(scan)[0]?.fixAvailable).toBe(false);
  });

  it("finds a fix listed on any record in the advisory group", () => {
    const scan = scanOf(
      pkg("a", "1.0.0", [{ id: "CVE-2026-9", score: "8", fixed: false }]),
    );
    const p = scan.results![0]!.packages![0]!;
    p.groups![0]!.ids.push("GHSA-9");
    p.vulnerabilities!.push({
      id: "GHSA-9",
      affected: [
        {
          package: { name: "a", ecosystem: "npm" },
          ranges: [{ events: [{ introduced: "0" }, { fixed: "1.0.1" }] }],
        },
      ],
    });
    expect(findingsFromScan(scan)[0]?.fixAvailable).toBe(true);
  });

  it("handles a scan with no results", () => {
    expect(compareScans({ results: null }, { results: [] }).introduced).toEqual(
      [],
    );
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

describe("scanAndCompare", () => {
  type ScanCall = { lockfiles: string[]; config?: string; download?: boolean };
  const qs = (version: string) =>
    pkg("qs", version, [{ id: "GHSA-qs", score: "7.5" }]);
  // Stands in for osv-scanner over several lockfiles: the config's override
  // accepts GHSA-qs on qs@1.0.0 only.
  const fakeScanner =
    (calls: ScanCall[], lockfiles: Record<string, ReturnType<typeof pkg>[]>) =>
    (
      paths: string[],
      opts: { config?: string; download?: boolean } = {},
    ): OsvScan => {
      calls.push({ lockfiles: paths, ...opts });
      return {
        results: paths.map((path) => ({
          source: { path },
          packages: (lockfiles[path] ?? []).filter(
            (p) =>
              !(
                opts.config &&
                p.package.name === "qs" &&
                p.package.version === "1.0.0"
              ),
          ),
        })),
      };
    };

  // lockedPackages reads these; the fake scanner reads only the paths.
  const LOCK =
    '{ "packages": { "left-pad": ["left-pad@1.3.0", "", {}, "sha512-a"], }, }';
  const EMPTY_LOCK = '{ "lockfileVersion": 1, "packages": {}, }';
  const pairOf = (
    base: string | null,
    head: string,
    baseText: string | null = base && LOCK,
    headText = LOCK,
  ) => ({ base, head, baseText, headText });
  const pair = [pairOf("/base/bun.lock", "/head/bun.lock")];

  it("scans both lockfiles in one run, with the config and one database download", () => {
    const calls: ScanCall[] = [];
    scanAndCompare(
      pair,
      "osv-scanner.toml",
      fakeScanner(calls, {
        "/base/bun.lock": [qs("1.0.0")],
        "/head/bun.lock": [qs("1.0.0")],
      }),
    );
    expect(calls).toEqual([
      {
        lockfiles: ["/base/bun.lock", "/head/bun.lock"],
        config: "osv-scanner.toml",
        download: true,
      },
    ]);
  });

  it("blocks a new affected version beside one an exception accepts", () => {
    const [{ result }] = scanAndCompare(
      pair,
      "osv-scanner.toml",
      fakeScanner([], {
        "/base/bun.lock": [qs("1.0.0")],
        "/head/bun.lock": [qs("1.0.0"), qs("2.0.0")],
      }),
    );
    expect(result.blocking.map((f) => f.version)).toEqual(["2.0.0"]);
  });

  it("blocks an advisory in an ecosystem only the head lockfile uses", () => {
    const requests = pkg("requests", "2.0.0", [
      { id: "GHSA-req", score: "9.1" },
    ]);
    requests.package.ecosystem = "PyPI";
    const [{ result }] = scanAndCompare(
      pair,
      "osv-scanner.toml",
      fakeScanner([], {
        "/base/bun.lock": [pkg("left-pad", "1.0.0")],
        "/head/bun.lock": [pkg("left-pad", "1.0.0"), requests],
      }),
    );
    expect(result.blocking.map((f) => `${f.pkg}@${f.version}`)).toEqual([
      "requests@2.0.0",
    ]);
  });

  it("fails when the scan fails", () => {
    expect(() =>
      scanAndCompare(pair, "osv-scanner.toml", () => {
        throw new Error("osv-scanner failed (exit 127)");
      }),
    ).toThrow("exit 127");
  });

  it("scans every gated lockfile and its base in the same run, and compares each pair", () => {
    const calls: ScanCall[] = [];
    const gated = scanAndCompare(
      [
        pairOf("/base/bun.lock", "/head/bun.lock"),
        pairOf("/base/x/bun.lock", "/head/x/bun.lock"),
      ],
      "osv-scanner.toml",
      fakeScanner(calls, {
        "/base/bun.lock": [qs("2.0.0")],
        "/head/bun.lock": [qs("2.0.0")],
        "/base/x/bun.lock": [pkg("left-pad", "1.3.0")],
        "/head/x/bun.lock": [pkg("left-pad", "1.3.0"), qs("2.0.0")],
      }),
    );
    expect(calls.map((c) => c.lockfiles)).toEqual([
      [
        "/base/bun.lock",
        "/head/bun.lock",
        "/base/x/bun.lock",
        "/head/x/bun.lock",
      ],
    ]);
    expect(gated[0]!.result.existing.map((f) => f.id)).toEqual(["GHSA-qs"]);
    expect(gated[0]!.result.blocking).toEqual([]);
    expect(gated[1]!.result.blocking.map((f) => f.id)).toEqual(["GHSA-qs"]);
    expect([...packageVersions(gated[1]!.head)]).toEqual([
      "left-pad@1.3.0",
      "qs@2.0.0",
    ]);
  });

  it("treats every advisory in a lockfile the PR adds as introduced", () => {
    const calls: ScanCall[] = [];
    const [gated] = scanAndCompare(
      [pairOf(null, "/head/new/bun.lock")],
      "osv-scanner.toml",
      fakeScanner(calls, { "/head/new/bun.lock": [qs("2.0.0")] }),
    );
    expect(calls.map((c) => c.lockfiles)).toEqual([["/head/new/bun.lock"]]);
    expect(gated!.base).toEqual({ results: [] });
    expect(gated!.result.blocking.map((f) => f.id)).toEqual(["GHSA-qs"]);
  });

  it("passes a PR that adds the first package to an empty lockfile", () => {
    const calls: ScanCall[] = [];
    const [gated] = scanAndCompare(
      [pairOf("/base/bun.lock", "/head/bun.lock", EMPTY_LOCK)],
      "osv-scanner.toml",
      fakeScanner(calls, { "/head/bun.lock": [pkg("left-pad", "1.3.0")] }),
    );
    expect(calls.map((c) => c.lockfiles)).toEqual([["/head/bun.lock"]]);
    expect(gated!.base).toEqual({ results: [] });
    expect(gated!.result.blocking).toEqual([]);
  });

  it("does not run the scanner when every lockfile is empty", () => {
    const calls: ScanCall[] = [];
    const [gated] = scanAndCompare(
      [pairOf("/base/bun.lock", "/head/bun.lock", EMPTY_LOCK, EMPTY_LOCK)],
      "osv-scanner.toml",
      fakeScanner(calls, {}),
    );
    expect(calls).toEqual([]);
    expect(gated!.result.blocking).toEqual([]);
  });

  it("passes on the packages the run's exceptions left out", () => {
    const ignoredPackages = new Set(["js-yaml@4.3.2"]);
    const scanner = (paths: string[]): OsvScan => ({
      results: paths.map((path) => ({
        source: { path },
        packages: [qs("2.0.0")],
      })),
      ignoredPackages,
    });
    const [gated] = scanAndCompare(
      [pairOf(null, "/head/bun.lock")],
      "osv-scanner.toml",
      scanner,
    );
    expect(gated!.ignored).toBe(ignoredPackages);
  });
});

describe("parseOsvConfig and invalidExceptions", () => {
  it("rejects a key set twice in one entry, in any case", () => {
    const toml = [
      "[[PackageOverrides]]",
      'name = "qs"',
      "ignore = false",
      "Ignore = true",
      'reason = "dev only"',
    ].join("\n");
    expect(() => parseOsvConfig(toml)).toThrow(
      'osv-scanner.toml line 4: "Ignore" is set twice in one entry',
    );
  });

  it("reads entries, trailing comments, spaced headers and a # inside a string", () => {
    const toml = [
      "# header comment",
      "[[IgnoredVulns]] # temporary",
      'id = "GHSA-1" # trailing comment',
      "ignoreUntil = 2027-01-01",
      'reason = "dev server only, \\"quoted\\" #not-a-comment"',
      "",
      "[[ IgnoredVulns ]]",
      "id = 'GHSA-2'",
    ].join("\n");
    const config = parseOsvConfig(toml);
    expect(config.IgnoredVulns).toEqual([
      {
        id: "GHSA-1",
        ignoreuntil: "2027-01-01",
        reason: 'dev server only, "quoted" #not-a-comment',
      },
      { id: "GHSA-2" },
    ]);
    expect(invalidExceptions(config)).toEqual(["GHSA-2 has no reason"]);
  });

  it("reads a commented-out example as no entries", () => {
    expect(parseOsvConfig('# [[IgnoredVulns]]\n# id = "GHSA-x"\n')).toEqual({
      IgnoredVulns: [],
      PackageOverrides: [],
    });
  });

  it("requires a reason on every package override that hides vulnerabilities", () => {
    const toml = [
      "[[PackageOverrides]]",
      'name = "a"',
      "ignore = true",
      "[[PackageOverrides]]",
      'name = "b"',
      "vulnerability.ignore = true",
      "[[PackageOverrides]]",
      'name = "d"',
      "vulnerability.ignore = true",
      'reason = "vendored and patched"',
      "[[PackageOverrides]]",
      'name = "e"',
      'license.override = ["MIT"]',
      "[[PackageOverrides]]",
      'name = "f"',
      "license.ignore = true",
    ].join("\n");
    expect(invalidExceptions(parseOsvConfig(toml))).toEqual([
      "a ignores vulnerabilities without a reason",
      "b ignores vulnerabilities without a reason",
    ]);
  });

  it("matches table and key names case-insensitively, as osv-scanner does", () => {
    const toml = [
      "[[ignoredvulns]]",
      'ID = "GHSA-1"',
      "[[PACKAGEOVERRIDES]]",
      'Name = "a"',
      "Ignore = true",
      "[[PackageOverrides]]",
      'name = "b"',
      "Vulnerability.IGNORE = true",
      'Reason = "patched in our fork"',
    ].join("\n");
    expect(invalidExceptions(parseOsvConfig(toml))).toEqual([
      "GHSA-1 has no reason",
      "a ignores vulnerabilities without a reason",
    ]);
  });

  it.each([
    ['[[Unknown]]\nid = "x"', /does not check \[\[Unknown\]\]/],
    ["[PackageOverrides.vulnerability]\nignore = true", /cannot check/],
    ['[[IgnoredVulns]]\nreason = """\nwhy\n"""', /multi-line/],
    ["[[IgnoredVulns]]\nid = \n", /cannot read/],
    ['[[IgnoredVulns]]\nid = "unterminated\n', /cannot read the string/],
    [
      '[[PackageOverrides]]\nname = "x"\nvulnerability = { ignore = true }',
      /dotted keys/,
    ],
    [
      '[[PackageOverrides]]\nname = "x"\nvulnerability = { "ignore" = true }',
      /dotted keys/,
    ],
    ['[[IgnoredVulns]]\nid = { value = "GHSA-1" }', /dotted keys/],
    ['[[PackageOverrides]]\n"vulnerability".ignore = true', /cannot read/],
    ['[[PackageOverrides]]\nvulnerability."ignore" = true', /cannot read/],
    ['IgnoredVulns = [{ id = "GHSA-1" }]', /no top-level settings/],
    [
      'PackageOverrides = [{ name = "x", ignore = true }]',
      /no top-level settings/,
    ],
    ['GoVersionOverride = "1.22"', /no top-level settings/],
  ])("fails closed on %j", (toml, error) => {
    expect(() => parseOsvConfig(toml)).toThrow(error);
  });
});

describe("exceptionFormatProblems", () => {
  const today = "2026-12-04";
  const ignored = (id: string, reason?: string) =>
    [
      "[[IgnoredVulns]]",
      `id = "${id}"`,
      ...(reason === undefined ? [] : [`reason = "${reason}"`]),
    ].join("\n");
  const problems = (toml: string) =>
    exceptionFormatProblems(parseOsvConfig(toml), today);

  it("accepts each category in the format .grype.yaml uses", () => {
    const toml = [
      ignored(
        "GHSA-1",
        "release-age-wait: fixed in tar 8.0.2, a major published 2026-11-28; clears the wait on 2026-12-12.",
      ),
      ignored(
        "GHSA-2",
        "no-upstream-fix: fixed in qs 6.14.1, arrives with the next express release; revisit by 2026-12-20.",
      ),
      ignored("GHSA-3", "false-positive: OSV reads the fork as upstream."),
      ignored(
        "GHSA-4",
        "no-fix: no release fixes it; only the dev server parses this input. Revisit by 2026-12-20.",
      ),
      [
        "[[PackageOverrides]]",
        'name = "esbuild"',
        "ignore = true",
        'reason = "build-tool: bundles our own code at build time."',
      ].join("\n"),
    ].join("\n");
    expect(problems(toml)).toEqual([]);
  });

  it("keeps an entry valid on the day it clears the wait", () => {
    expect(
      problems(
        ignored(
          "GHSA-1",
          "release-age-wait: fixed in tar 8.0.2; clears the wait on 2026-12-04.",
        ),
      ),
    ).toEqual([]);
  });

  it("fails a release-age-wait entry the day after its date", () => {
    expect(
      problems(
        ignored(
          "GHSA-1",
          "release-age-wait: fixed in tar 8.0.2; clears the wait on 2026-12-03.",
        ),
      ),
    ).toEqual([
      "GHSA-1 waited for a release that cleared the wait on 2026-12-03; land the upgrade and remove the entry",
    ]);
  });

  it.each([
    [
      "no-upstream-fix",
      "no-upstream-fix: fixed in qs 6.14.1, arrives with the next express release; revisit by 2026-12-03.",
    ],
    [
      "no-fix",
      "no-fix: only the dev server parses this input; revisit by 2026-12-03.",
    ],
  ])("keeps a %s entry through its revisit date and fails it the day after", (_, reason) => {
    expect(
      exceptionFormatProblems(
        parseOsvConfig(ignored("GHSA-1", reason)),
        "2026-12-03",
      ),
    ).toEqual([]);
    expect(problems(ignored("GHSA-1", reason))).toEqual([
      "GHSA-1 was due for a revisit on 2026-12-03; check for a fix, then upgrade and remove the entry or set a new revisit date",
    ]);
  });

  it.each([
    ["an uncategorized reason", "dev server only", /must start with one of/],
    [
      "a release-age-wait without a date",
      "release-age-wait: fixed in tar 8.0.2.",
      /clears the wait on YYYY-MM-DD/,
    ],
    [
      "a release-age-wait with an impossible date",
      "release-age-wait: fixed in tar 8.0.2; clears the wait on 2026-02-30.",
      /clears the wait on YYYY-MM-DD/,
    ],
    [
      "a release-age-wait without the fixed version",
      "release-age-wait: clears the wait on 2026-12-12.",
      /fixed in <package> <version>/,
    ],
    [
      "a no-upstream-fix without the release that brings it",
      "no-upstream-fix: fixed in qs 6.14.1; revisit by 2026-12-20.",
      /arrives with <release>/,
    ],
    [
      "a no-upstream-fix without a revisit date",
      "no-upstream-fix: fixed in qs 6.14.1, arrives with the next express release.",
      /revisit by YYYY-MM-DD/,
    ],
    [
      "a no-fix without a revisit date",
      "no-fix: only the dev server parses this input.",
      /revisit by YYYY-MM-DD/,
    ],
    [
      "a no-fix with an impossible revisit date",
      "no-fix: only the dev server parses this input; revisit by 2026-02-30.",
      /revisit by YYYY-MM-DD/,
    ],
  ])("rejects %s", (_, reason, error) => {
    const found = problems(ignored("GHSA-1", reason));
    expect(found).toHaveLength(1);
    expect(found[0]).toMatch(error);
  });

  it("still reports a missing reason", () => {
    expect(problems(ignored("GHSA-1"))).toEqual([
      "GHSA-1 has no reason",
      "GHSA-1: the reason must start with one of `offensive-tool:`, `build-tool:`, `false-positive:`, `no-upstream-fix:`, `no-fix:`, `release-age-wait:` and say why",
    ]);
  });

  it("lets only offensive-tool and build-tool hide a whole package", () => {
    const toml = [
      "[[PackageOverrides]]",
      'name = "qs"',
      "vulnerability.ignore = true",
      'reason = "false-positive: not reachable."',
      "[[PackageOverrides]]",
      'name = "x"',
      "license.ignore = true",
    ].join("\n");
    expect(problems(toml)).toEqual([
      "[[PackageOverrides]] qs hides every advisory on a package, which only `offensive-tool` and `build-tool` may do; accept each advisory in an [[IgnoredVulns]] entry",
    ]);
  });
});

describe("renderSummary", () => {
  const read = (total: number, extra: Partial<Coverage> = {}): Coverage => ({
    total,
    other: 0,
    missing: [],
    hidden: [],
    ...extra,
  });
  const fullyRead = { head: read(0), base: read(0) };

  it("names blocking findings, counts existing ones and lists added licenses", () => {
    const base = scanOf(
      pkg("old", "1.0.0", [{ id: "GHSA-old", score: "9.1" }]),
    );
    const head = scanOf(
      pkg("old", "1.0.0", [{ id: "GHSA-old", score: "9.1" }]),
      pkg("new", "1.0.0", [{ id: "GHSA-new", score: "7.2" }]),
    );
    const summary = renderSummary(
      compareScans(base, head),
      new Map([["new@1.0.0", "MIT"]]),
      "prototypes/x/bun.lock",
      { head: read(2), base: read(1) },
    );
    expect(summary).toMatch(
      /^## Vulnerable dependencies in `prototypes\/x\/bun.lock`/,
    );
    expect(summary).toContain(
      "**Blocked:** this PR introduces 1 critical, high or malware advisories in `prototypes/x/bun.lock`",
    );
    expect(summary).toContain(
      "osv-scanner read all 2 registry packages locked in `prototypes/x/bun.lock`.",
    );
    expect(summary).toContain(
      "| high (7.2) | `new@1.0.0` | GHSA-new | yes | GHSA-new summary |",
    );
    expect(summary).toContain("Not blocking: 1 critical.");
    expect(summary).not.toContain("Not gated");
    expect(summary).toContain("| `new@1.0.0` | MIT |");
  });

  it("redacts the advisories already in the lockfile to counts, keeping what the PR introduces", () => {
    const base = scanOf(
      pkg("old", "1.0.0", [{ id: "GHSA-old", score: "9.1" }]),
    );
    const head = scanOf(
      pkg("old", "1.0.0", [{ id: "GHSA-old", score: "9.1" }]),
      pkg("new", "1.0.0", [{ id: "GHSA-new", score: "7.2" }]),
    );
    const summary = renderSummary(
      compareScans(base, head),
      new Map(),
      "package-lock.json",
      { head: read(2), base: read(1) },
      { redact: true },
    );
    expect(summary).toContain(
      "| high (7.2) | `new@1.0.0` | GHSA-new | yes | GHSA-new summary |",
    );
    expect(summary).toContain("Not blocking: 1 critical.");
    expect(summary).toContain(REDACTED_DETAIL);
    for (const secret of ["GHSA-old", "old@1.0.0", "<details>"])
      expect(summary).not.toContain(secret);
    expect(
      renderSummary(compareScans(base, head), new Map(), "package-lock.json", {
        head: read(2),
        base: read(1),
      }),
    ).toContain("GHSA-old");
  });

  it("keeps external license and advisory text inside its table cell", () => {
    const head = scanOf(
      pkg("new", "1.0.0", [{ id: "GHSA-new", score: "7.2" }]),
    );
    head.results![0]!.packages![0]!.vulnerabilities![0]!.summary =
      "first | line\n## injected";
    const summary = renderSummary(
      compareScans(scanOf(), head),
      new Map([["new@1.0.0", "MIT |\n| `evil@1.0.0` | ISC"]]),
      "bun.lock",
      fullyRead,
    );
    expect(summary).toContain(
      "| GHSA-new | yes | first \\| line ## injected |",
    );
    expect(summary).toContain(
      "| `new@1.0.0` | MIT \\| \\| `evil@1.0.0` \\| ISC |",
    );
    expect(summary).not.toMatch(/^## injected/m);
    expect(summary).not.toMatch(/^\| `evil@1\.0\.0`/m);
  });

  it("says nothing was introduced when the PR is clean", () => {
    const summary = renderSummary(
      compareScans(scanOf(), scanOf()),
      new Map(),
      "bun.lock",
      fullyRead,
    );
    expect(summary).toContain(
      "No critical, high or malware advisories introduced in `bun.lock`",
    );
  });

  it("blocks on unread head packages and warns on unread base packages", () => {
    const missing = Array.from(
      { length: 22 },
      (_, i) => `p${String(i).padStart(2, "0")}@1.0.0`,
    );
    const summary = renderSummary(
      compareScans(scanOf(), scanOf()),
      new Map(),
      "bun.lock",
      {
        head: read(40, { missing, other: 3 }),
        base: read(40, { missing: ["old@1.0.0"] }),
      },
    );
    expect(summary).toContain(
      "**Blocked:** osv-scanner did not read 22 of the 40 registry packages locked in `bun.lock`",
    );
    expect(summary).toContain("`p19@1.0.0`, and 2 more.");
    expect(summary).not.toContain("p20@1.0.0");
    expect(summary).toContain(
      "3 workspace, link, file or Git entries are not counted.",
    );
    expect(summary).toContain(
      "**Warning:** osv-scanner did not read 1 of the 40 registry packages in the merge base's `bun.lock`: `old@1.0.0`.",
    );
  });

  it("notes packages hidden by an override and a lockfile new in the PR", () => {
    const summary = renderSummary(
      compareScans(scanOf(), scanOf()),
      new Map(),
      "new/bun.lock",
      { head: read(5, { hidden: ["js-yaml@4.3.2"] }), base: null },
    );
    expect(summary).toContain(
      "osv-scanner read all 5 registry packages locked in `new/bun.lock`, apart from 1 that `[[PackageOverrides]]` entries hide with `ignore = true`.",
    );
    expect(summary).toContain(
      "`new/bun.lock` is new in this PR, so every advisory in it counts as introduced.",
    );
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

// A bun.lock as bun writes it: trailing commas, workspaces, nested copies.
const BUN_LOCK = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", "dependencies": { "left-pad": "1.3.0", }, },
  },
  "packages": {
    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-a"],
    "@scope/pkg": ["@scope/pkg@2.0.0-beta.1", "", {}, "sha512-b"],
    "foo/left-pad": ["left-pad@1.3.0", "", {}, "sha512-a"],
    "bar/left-pad": ["left-pad@1.2.0", "", {}, "sha512-c"],
    "string-width-cjs": ["string-width@4.2.3", "", {}, "sha512-d"],
    "showcase": ["showcase@workspace:showcase"],
    "linked": ["linked@link:../linked", {}],
    "local": ["local@file:../local", {}],
    "rooted": ["rooted@root:", {}],
    "gitdep": ["gitdep@git+https://github.com/a/gitdep.git#0123456", {}, "0123456"],
    "ghdep": ["ghdep@github:a/ghdep#0123456", {}, "a-ghdep-0123456"],
    "tardep": ["tardep@https://example.com/tardep-1.0.0.tgz", {}],
    "localtar": ["localtar@./vendor/localtar-1.0.0.tgz", {}],
    "uptar": ["uptar@../vendor/uptar-1.0.0.tgz", {}],
    "abstar": ["abstar@/opt/vendor/abstar-1.0.0.tgz", {}],
  },
}
`;

const PACKAGE_LOCK = JSON.stringify({
  name: "root",
  lockfileVersion: 3,
  packages: {
    "": { name: "root", workspaces: ["packages/a"] },
    "packages/a": { name: "a", version: "0.1.0" },
    "node_modules/a": { resolved: "packages/a", link: true },
    "node_modules/minimist": {
      version: "1.2.5",
      resolved: "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz",
    },
    "node_modules/foo/node_modules/minimist": { version: "1.2.5" },
    "node_modules/foo": { version: "2.0.0", dev: true },
    "node_modules/my-alias": { name: "lodash", version: "4.17.20" },
    "node_modules/@scope/x": { version: "1.0.0" },
    "node_modules/gitdep": {
      version: "1.0.0",
      resolved: "git+ssh://git@github.com/a/gitdep.git#0123456",
    },
    "node_modules/tardep": {
      version: "1.0.0",
      resolved: "https://example.com/tardep-1.0.0.tgz",
    },
  },
});

describe("lockedPackages", () => {
  it("reads the distinct registry packages of a bun.lock, aliases under their real name", () => {
    const locked = lockedPackages("bun.lock", BUN_LOCK);
    expect([...locked.registry].sort()).toEqual([
      "@scope/pkg@2.0.0-beta.1",
      "left-pad@1.2.0",
      "left-pad@1.3.0",
      "string-width@4.2.3",
    ]);
    // Workspace, link, file, root, Git, GitHub, tarball URL and local tarball entries.
    expect(locked.other).toBe(10);
  });

  it("reads the distinct registry packages of a package-lock.json", () => {
    const locked = lockedPackages("x/package-lock.json", PACKAGE_LOCK);
    expect([...locked.registry].sort()).toEqual([
      "@scope/x@1.0.0",
      "foo@2.0.0",
      "lodash@4.17.20",
      "minimist@1.2.5",
      "tardep@1.0.0",
    ]);
    // The workspace target, its link and the Git dependency.
    expect(locked.other).toBe(3);
  });

  it("fails on a bun.lock entry it cannot read, such as one with an empty version", () => {
    const lock = (entry: string) => `{ "packages": { "foo": ${entry}, }, }`;
    expect(() =>
      lockedPackages("bun.lock", lock('["foo@", "", {}, "sha512-a"]')),
    ).toThrow('cannot read the version of "foo" (foo@)');
    expect(() => lockedPackages("bun.lock", lock('["foo"]'))).toThrow(
      'cannot read the package entry "foo"',
    );
    expect(() => lockedPackages("bun.lock", lock('"foo@1.0.0"'))).toThrow(
      'cannot read the package entry "foo"',
    );
    expect(() => lockedPackages("bun.lock", lock("[]"))).toThrow(
      'cannot read the package entry "foo"',
    );
    expect(() => lockedPackages("bun.lock", lock('["foo@latest"]'))).toThrow(
      "cannot read the version",
    );
  });

  it("fails on a package-lock.json entry without a version it can read", () => {
    const lock = (entry: object) =>
      JSON.stringify({ packages: { "": {}, "node_modules/foo": entry } });
    expect(() => lockedPackages("package-lock.json", lock({}))).toThrow(
      'cannot read the version of "node_modules/foo"',
    );
    expect(() =>
      lockedPackages("package-lock.json", lock({ version: "" })),
    ).toThrow("cannot read the version");
  });

  it("fails on a lockfile with no packages map, or one it does not read", () => {
    expect(() =>
      lockedPackages("bun.lock", '{ "lockfileVersion": 1, }'),
    ).toThrow("no packages map");
    expect(() =>
      lockedPackages(
        "package-lock.json",
        JSON.stringify({ lockfileVersion: 1, dependencies: {} }),
      ),
    ).toThrow("no packages map");
    expect(() => lockedPackages("yarn.lock", "")).toThrow(
      "reads bun.lock and package-lock.json only",
    );
    expect(() => lockedPackages("bun.lock", '{ "packages": ')).toThrow(
      SyntaxError,
    );
  });
});

describe("unreadPackages", () => {
  const locked = {
    registry: new Set(["left-pad@1.3.0", "js-yaml@4.3.2", "@scope/pkg@2.0.0"]),
    other: 2,
  };

  it("passes when osv-scanner read every registry package", () => {
    const scan = scanOf(
      pkg("left-pad", "1.3.0"),
      pkg("js-yaml", "4.3.2"),
      pkg("@scope/pkg", "2.0.0"),
      pkg("ws", "workspace:ws"),
    );
    expect(unreadPackages(locked, scan, new Set())).toEqual({
      total: 3,
      other: 2,
      missing: [],
      hidden: [],
    });
  });

  it("names each registry package the scan is missing", () => {
    expect(
      unreadPackages(locked, scanOf(pkg("left-pad", "1.3.0")), new Set())
        .missing,
    ).toEqual(["@scope/pkg@2.0.0", "js-yaml@4.3.2"]);
  });

  it("counts a package osv-scanner read with an empty version as unread", () => {
    // osv-scanner 2.7.1 reads a malformed bun.lock entry such as ["js-yaml@"] as js-yaml with no version.
    const scan = scanOf(
      pkg("left-pad", "1.3.0"),
      pkg("js-yaml", ""),
      pkg("@scope/pkg", "2.0.0"),
    );
    expect(unreadPackages(locked, scan, new Set()).missing).toEqual([
      "js-yaml@4.3.2",
    ]);
  });

  it("excepts a package osv-scanner says an override left out, and only that version", () => {
    const scan = scanOf(pkg("left-pad", "1.3.0"), pkg("@scope/pkg", "2.0.0"));
    expect(unreadPackages(locked, scan, new Set(["js-yaml@4.3.2"]))).toEqual({
      total: 3,
      other: 2,
      missing: [],
      hidden: ["js-yaml@4.3.2"],
    });
    expect(
      unreadPackages(locked, scan, new Set(["js-yaml@4.0.0"])).missing,
    ).toEqual(["js-yaml@4.3.2"]);
  });

  it("matches the names and versions osv-scanner 2.7.1 reports for each kind of bun.lock entry", () => {
    const scan = scanOf(
      pkg("left-pad", "1.3.0"),
      pkg("left-pad", "1.2.0"),
      pkg("@scope/pkg", "2.0.0-beta.1"),
      pkg("string-width", "4.2.3"),
      pkg("showcase", "workspace:showcase"),
      pkg("https://github.com/a/gitdep", ""),
    );
    expect(
      unreadPackages(lockedPackages("bun.lock", BUN_LOCK), scan, new Set())
        .missing,
    ).toEqual([]);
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

describe("ignoredVulnsFrom and staleExceptions", () => {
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

  it("names the [[IgnoredVulns]] entries that hid nothing, in any case", () => {
    const config = parseOsvConfig(
      ["GHSA-25mm-r35j-6hgm", "GHSA-lower-case", "GHSA-gone-gone-gone"]
        .map((id) =>
          [
            "[[IgnoredVulns]]",
            `id = "${id}"`,
            'reason = "false-positive: x."',
          ].join("\n"),
        )
        .join("\n"),
    );
    expect(staleExceptions(config, ignoredVulnsFrom(log), true)).toEqual([
      "GHSA-gone-gone-gone",
    ]);
    // An entry for a package osv-scanner never read could not have matched.
    expect(staleExceptions(config, ignoredVulnsFrom(log), false)).toEqual([]);
  });
});

describe("lookupLicenses", () => {
  const respond = (body: unknown, status = 200) =>
    Promise.resolve(new Response(JSON.stringify(body), { status }));

  it("reads string and object licenses from the registry, scoped names included", async () => {
    const fetcher = vi.fn((url: string) =>
      url.includes("%40scope%2fpkg") || url.includes("@scope%2fpkg")
        ? respond({ license: { type: "Apache-2.0" } })
        : respond({ license: "MIT" }),
    );
    const licenses = await lookupLicenses(
      ["plain@1.0.0", "@scope/pkg@2.0.0"],
      fetcher as unknown as typeof fetch,
    );
    expect(licenses.get("plain@1.0.0")).toBe("MIT");
    expect(licenses.get("@scope/pkg@2.0.0")).toBe("Apache-2.0");
    expect(fetcher).toHaveBeenCalledWith(
      "https://registry.npmjs.org/@scope%2fpkg/2.0.0",
      expect.anything(),
    );
  });

  it("reports a missing license and registry failures without throwing", async () => {
    const fetcher = vi.fn((url: string) => {
      if (url.includes("down")) return Promise.reject(new Error("ECONNRESET"));
      if (url.includes("gone")) return respond({}, 404);
      return respond({});
    });
    const licenses = await lookupLicenses(
      ["bare@1.0.0", "gone@1.0.0", "down@1.0.0"],
      fetcher as unknown as typeof fetch,
    );
    expect(licenses.get("bare@1.0.0")).toBe("none declared");
    expect(licenses.get("gone@1.0.0")).toBe("unknown (registry 404)");
    expect(licenses.get("down@1.0.0")).toBe("unknown (registry unreachable)");
  });

  it("gives up on a registry request that stalls", async () => {
    const fetcher = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_, reject) =>
          init?.signal?.addEventListener("abort", () =>
            reject(init.signal?.reason),
          ),
        ),
    );
    const licenses = await lookupLicenses(
      ["slow@1.0.0"],
      fetcher as unknown as typeof fetch,
      20,
    );
    expect(licenses.get("slow@1.0.0")).toBe("unknown (registry unreachable)");
  });

  it("stops after the lookup cap", async () => {
    const fetcher = vi.fn(() => respond({ license: "MIT" }));
    const packages = Array.from({ length: 250 }, (_, i) => `p${i}@1.0.0`);
    const licenses = await lookupLicenses(
      packages,
      fetcher as unknown as typeof fetch,
    );
    expect(licenses.size).toBe(200);
  });
});

describe("GATED_LOCKFILES", () => {
  it("gates bun.lock and the sandbox image lockfile, and each exists", () => {
    expect(GATED_LOCKFILES).toEqual([
      "bun.lock",
      "src/core/agents/offSecAgent/tools/offsec-sandbox/package-lock.json",
    ]);
    for (const path of GATED_LOCKFILES)
      expect(existsSync(join(import.meta.dirname, "..", path))).toBe(true);
  });

  it("reads every entry of the sandbox image lockfile as a registry package", () => {
    const path =
      "src/core/agents/offSecAgent/tools/offsec-sandbox/package-lock.json";
    const locked = lockedPackages(
      path,
      readFileSync(join(import.meta.dirname, "..", path), "utf8"),
    );
    expect(locked.registry.size).toBeGreaterThan(0);
    const manifest = JSON.parse(
      readFileSync(
        join(
          import.meta.dirname,
          "..",
          path.replace(/package-lock\.json$/, "package.json"),
        ),
        "utf8",
      ),
    ) as { dependencies: Record<string, string> };
    const lock = JSON.parse(
      readFileSync(join(import.meta.dirname, "..", path), "utf8"),
    ) as { packages: Record<string, { version?: string }> };
    for (const [name, version] of Object.entries(manifest.dependencies)) {
      // The top-level install, not a nested copy, is what the manifest pins.
      expect(lock.packages[`node_modules/${name}`]?.version).toBe(version);
      expect(locked.registry).toContain(`${name}@${version}`);
    }
    expect(locked.other).toBe(0);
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
    expect([...directDependencies("bun.lock", lock)].sort()).toEqual([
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
    expect([...directDependencies("bun.lock", lock)].sort()).toEqual([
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
    expect([...directDependencies("package-lock.json", lock)].sort()).toEqual([
      "camoufox-js@0.13.0",
      "typescript@5.8.2",
    ]);
  });
});

describe("fullScanFindings and renderFullSummary", () => {
  const scan = scanOf(
    pkg("tar", "7.5.24", [{ id: "GHSA-high", score: "7.2" }]),
    pkg("qs", "6.0.0", [{ id: "GHSA-medium", score: "5" }]),
    pkg("evil", "1.0.0", [{ id: "MAL-1", fixed: false }]),
  );

  it("keeps every critical, high and malware advisory, existing or not", () => {
    const findings = fullScanFindings(
      scan,
      "bun.lock",
      new Set(["tar@7.5.24"]),
    );
    expect(findings).toEqual([
      expect.objectContaining({
        lockfile: "bun.lock",
        package: "tar",
        advisory: "GHSA-high",
        severity: "high",
        fixedIn: "9.9.9",
        direct: true,
        fix: "major-bump",
      }),
      expect.objectContaining({
        package: "evil",
        severity: "malware",
        fixedIn: null,
        direct: false,
        fix: "remove",
      }),
    ]);
  });

  it("suggests an override for a nested copy of a direct dependency", () => {
    const findings = fullScanFindings(
      scanOf(
        pkg("postcss", "9.0.0", [{ id: "GHSA-root", score: "7.5" }]),
        pkg("postcss", "9.9.1", [{ id: "GHSA-nested", score: "7.5" }]),
      ),
      "bun.lock",
      new Set(["postcss@9.0.0"]),
    );
    expect(findings.map((f) => [f.version, f.direct, f.fix] as const)).toEqual([
      ["9.0.0", true, "upgrade"],
      ["9.9.1", false, "override"],
    ]);
  });

  it("summarizes findings and what was not checked", () => {
    const summary = renderFullSummary({
      scanner: "osv",
      lockfiles: ["bun.lock"],
      findings: fullScanFindings(scan, "bun.lock", new Set()),
      problems: ["osv-scanner did not read 1 of the 2 registry packages"],
      staleExceptions: [],
    });
    expect(summary).toContain("**Not checked:** osv-scanner did not read");
    expect(summary).toContain(
      "| high (7.2) | `bun.lock` | `tar@7.5.24` | GHSA-high | 9.9.9 | major-bump |",
    );
    expect(summary).not.toContain("Stale");
    expect(
      renderFullSummary({
        scanner: "osv",
        lockfiles: ["bun.lock"],
        findings: [],
        problems: [],
        staleExceptions: [],
      }),
    ).toContain("No unaccepted critical, high or malware advisories.");
  });

  it("lists stale entries as information, clean or not", () => {
    const summary = renderFullSummary({
      scanner: "osv",
      lockfiles: ["bun.lock"],
      findings: [],
      problems: [],
      staleExceptions: ["GHSA-gone", "GHSA-old"],
    });
    expect(summary).toContain(
      "No unaccepted critical, high or malware advisories.",
    );
    expect(summary).toContain(
      "hid no finding in this scan and can be removed (information only): GHSA-gone, GHSA-old.",
    );
    const redacted = renderRedactedFullSummary({
      scanner: "osv",
      lockfiles: ["bun.lock"],
      findings: [],
      problems: [],
      staleExceptions: ["GHSA-gone", "GHSA-old"],
    });
    expect(redacted).toContain("## Full OSV scan: pass");
    expect(redacted).toContain("2 stale `osv-scanner.toml` entries");
    expect(redacted).not.toContain("GHSA");
  });

  it("redacts to counts: no advisory, package or lockfile", () => {
    const summary = renderRedactedFullSummary({
      scanner: "osv",
      lockfiles: ["bun.lock"],
      findings: fullScanFindings(scan, "bun.lock", new Set()),
      problems: ["osv-scanner did not read 1 of the 2 registry packages"],
      staleExceptions: [],
    });
    expect(summary).toContain("## Full OSV scan: fail");
    expect(summary).toMatch(
      /^\d+ unaccepted .*; 1 lockfiles not fully read or exceptions past their date or format\.$/m,
    );
    for (const secret of ["GHSA", "tar", "bun.lock", "9.9.9"])
      expect(summary).not.toContain(secret);
    expect(
      renderRedactedFullSummary({
        scanner: "osv",
        lockfiles: ["bun.lock"],
        findings: [],
        problems: [],
        staleExceptions: [],
      }),
    ).toContain("## Full OSV scan: pass");
  });
});

describe("fullScanExceptionProblems", () => {
  const today = "2026-12-04";
  const config = (clears: string) =>
    parseOsvConfig(
      [
        "[[IgnoredVulns]]",
        'id = "GHSA-wait"',
        `reason = "release-age-wait: fixed in tar 8.0.2; clears the wait on ${clears}."`,
      ].join("\n"),
    );
  const reportFor = (problems: string[]) => ({
    scanner: "osv" as const,
    lockfiles: ["bun.lock"],
    findings: [],
    problems,
    staleExceptions: [],
  });

  it.each([
    "no-upstream-fix: fixed in qs 6.14.1, arrives with the next express release; revisit by 2026-12-03.",
    "no-fix: only the dev server parses this input; revisit by 2026-12-03.",
  ])("fails the full scan on an entry past its revisit date: %s", (reason) => {
    const problems = fullScanExceptionProblems(
      parseOsvConfig(
        ["[[IgnoredVulns]]", 'id = "GHSA-due"', `reason = "${reason}"`].join(
          "\n",
        ),
      ),
      today,
    );
    expect(problems).toEqual([
      "`osv-scanner.toml` exception GHSA-due was due for a revisit on 2026-12-03; check for a fix, then upgrade and remove the entry or set a new revisit date",
    ]);
    expect(renderFullSummary(reportFor(problems))).toContain(
      "**Not checked:** `osv-scanner.toml` exception GHSA-due was due for a revisit",
    );
  });

  it("fails the full scan on a release-age-wait entry dated yesterday", () => {
    const problems = fullScanExceptionProblems(config("2026-12-03"), today);
    expect(problems).toEqual([
      "`osv-scanner.toml` exception GHSA-wait waited for a release that cleared the wait on 2026-12-03; land the upgrade and remove the entry",
    ]);
    expect(renderFullSummary(reportFor(problems))).toContain(
      "**Not checked:** `osv-scanner.toml` exception GHSA-wait waited for a release that cleared the wait on 2026-12-03",
    );
    const redacted = renderRedactedFullSummary(reportFor(problems));
    expect(redacted).toContain("## Full OSV scan: fail");
    expect(redacted).toMatch(/^0 unaccepted .*; 1 lockfiles not fully read/m);
    expect(redacted).not.toContain("GHSA");
  });

  it.each([
    "2026-12-04",
    "2026-12-05",
  ])("passes an entry that clears the wait on %s", (clears) => {
    expect(fullScanExceptionProblems(config(clears), today)).toEqual([]);
  });

  it("leaves out what invalidExceptions already rejects before the scan", () => {
    const toml = ["[[IgnoredVulns]]", 'id = "GHSA-1"'].join("\n");
    expect(invalidExceptions(parseOsvConfig(toml))).toEqual([
      "GHSA-1 has no reason",
    ]);
    expect(
      fullScanExceptionProblems(parseOsvConfig(toml), today),
    ).not.toContainEqual(expect.stringContaining("has no reason"));
  });
});

describe("the PR gate in redacted mode", () => {
  it("deletes its lockfile copies when the scan fails", () => {
    const work = mkdtempSync(join(tmpdir(), "osv-gate-test-"));
    try {
      const repo = join(work, "repo");
      const temp = join(work, "tmp");
      mkdirSync(repo);
      mkdirSync(temp);
      writeFileSync(join(repo, "osv-scanner.toml"), "");
      const git = (...args: string[]) =>
        spawnSync("git", args, { cwd: repo, encoding: "utf8" });
      git("init", "-q");
      git("add", ".");
      git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x");
      // No lockfiles in the repo, so reading the first one fails mid-scan.
      const res = spawnSync(
        "bun",
        [join(__dirname, "osv-gate.ts"), "--redact", "--base", "HEAD"],
        { cwd: repo, encoding: "utf8", env: { ...process.env, TMPDIR: temp } },
      );
      expect(res.stdout).toContain("OSV gate did not complete");
      expect(res.status).toBe(2);
      expect(readdirSync(temp)).toEqual([]);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
