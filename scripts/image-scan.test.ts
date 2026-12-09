import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, normalize } from "node:path";
import { describe, expect, it } from "vitest";
import { DOCKERFILE, parseDockerfile } from "./check-dockerfile-pins";
import {
  type CycloneDx,
  covers,
  distroQuery,
  type GrypeMatch,
  type GrypeReport,
  hasDistroData,
  IMAGES,
  judge,
  osCoverageGap,
  osPackageCount,
  POLICY_FILES,
  selectImages,
  summary,
} from "./image-scan";

const root = join(__dirname, "..");

const tracked = spawnSync("git", ["ls-files"], { cwd: root, encoding: "utf8" })
  .stdout.split("\n")
  .filter(Boolean);

// The local sources of COPY and ADD (not `--from`, not a URL), resolved from
// the build context.
function copiedSources(dockerfile: string, context: string): string[] {
  return parseDockerfile(readFileSync(join(root, dockerfile), "utf8"))
    .filter((i) => i.keyword === "COPY" || i.keyword === "ADD")
    .filter((i) => !/(^|\s)--from=/.test(i.args))
    .flatMap((i) =>
      i.args
        .split(/\s+/)
        .filter((word) => !word.startsWith("--"))
        .slice(0, -1),
    )
    .filter((source) => !source.includes("://"))
    .map((source) => normalize(join(context, source)));
}

describe("IMAGES", () => {
  it("has one entry for every tracked Dockerfile", () => {
    const dockerfiles = tracked.filter((path) => DOCKERFILE.test(path)).sort();
    expect(IMAGES.map((image) => image.dockerfile).sort()).toEqual(dockerfiles);
  });

  it("lists each image's Dockerfile and every file it copies in as inputs", () => {
    for (const image of IMAGES) {
      const needed = [
        image.dockerfile,
        ...copiedSources(image.dockerfile, image.context),
      ];
      for (const path of needed)
        expect(
          image.inputs.some((input) => covers(input, path)),
          `${image.name} copies ${path}`,
        ).toBe(true);
    }
  });
});

describe("copiedSources", () => {
  it("finds the lockfile the offsec images copy in", () => {
    expect(
      copiedSources(
        "src/core/agents/offSecAgent/tools/offsec-sandbox/offsec-camoufox.Dockerfile",
        "src/core/agents/offSecAgent/tools/offsec-sandbox",
      ),
    ).toEqual([
      "src/core/agents/offSecAgent/tools/offsec-sandbox/package.json",
      "src/core/agents/offSecAgent/tools/offsec-sandbox/package-lock.json",
    ]);
  });
});

describe("selectImages", () => {
  const names = (changed: string[]) => selectImages(changed).map((i) => i.name);

  it("selects the images whose inputs changed", () => {
    expect(names(["container/Dockerfile"])).toEqual(["kali"]);
    expect(
      names([
        "src/core/agents/offSecAgent/tools/offsec-sandbox/package-lock.json",
      ]),
    ).toEqual(["offsec-camoufox", "offsec-mcp-camoufox"]);
  });

  it("selects nothing for unrelated changes", () => {
    expect(names(["src/index.ts", "container/README.md"])).toEqual([]);
  });

  it("selects every image when what judges the scan changes", () => {
    for (const path of POLICY_FILES)
      expect(names([path])).toEqual(IMAGES.map((i) => i.name));
  });
});

const match = (severity: string, state: string): GrypeMatch => ({
  vulnerability: {
    id: `CVE-${severity}-${state}`,
    severity,
    fix: { state, versions: state === "fixed" ? ["1.0.1"] : [] },
  },
  artifact: {
    name: "lib",
    version: "1.0.0",
    type: "deb",
    locations: [{ path: "/var/lib/dpkg/status" }],
  },
});

const report = (...matches: GrypeMatch[]) => ({
  matches,
  ignoredMatches: [
    { ...match("High", "fixed"), appliedIgnoreRules: [{ reason: "x: y" }] },
    { ...match("High", "fixed"), appliedIgnoreRules: [{}] },
  ],
  descriptor: { version: "0.122.1" },
});

// Grype 0.122.1 report and CycloneDX SBOM pairs, each from one scan, trimmed:
// the Kali base with and without `--distro debian:14`, the benchmark's DinD
// base (Alpine 3.24), openSUSE Tumbleweed, busybox, hello-world, and
// debian:12-slim with its os-release files removed.
const readFixture = (file: string) =>
  JSON.parse(
    readFileSync(join(__dirname, "fixtures/image-scan", file), "utf8"),
  );
const fixture = (name: string): GrypeReport => readFixture(`${name}.json`);
const sbomOf = (name: string): CycloneDx => readFixture(`${name}.cdx.json`);

// What `grype db search --distro` answers against that database.
const NOT_PRESENT =
  "ERROR unable to get affected packages for vulnerability(publishedAfter=9999-01-01 00:00:00 +0000 UTC): OS not present";
const asked: string[] = [];
const grypeDb = (args: string[]) => {
  const query = args[args.indexOf("--distro") + 1] ?? "";
  asked.push(query);
  return ["debian:14", "alpine:3.24"].includes(query)
    ? { status: 0, stderr: "" }
    : { status: 1, stderr: NOT_PRESENT };
};

const verdictOf = (name: string) =>
  judge(
    fixture(name),
    osCoverageGap(fixture(name), sbomOf(name), (query) =>
      hasDistroData(query, grypeDb),
    ),
  );

describe("the OS coverage check", () => {
  it("fails Kali without the override, which Grype reads as debian 2026.3", () => {
    expect(verdictOf("kali-no-distro")).toMatchObject({
      passed: false,
      failing: [],
      osGap:
        "Grype has no vulnerability data for debian:2026.3 (79 OS packages)",
    });
  });

  it("fails openSUSE Tumbleweed, whose OS Grype cannot identify", () => {
    expect(verdictOf("tumbleweed")).toMatchObject({
      passed: false,
      failing: [],
      osGap: "Grype could not identify the OS of this image (123 OS packages)",
    });
  });

  it("fails Debian without an os-release, whose packages have no purl", () => {
    const sbom = sbomOf("debian-no-os-release");
    expect(sbom.components?.some((c) => c.purl)).toBe(false);
    expect(verdictOf("debian-no-os-release")).toMatchObject({
      passed: false,
      osGap: "Grype could not identify the OS of this image (88 OS packages)",
    });
  });

  it("passes Kali with --distro debian:14", () => {
    expect(verdictOf("kali-debian-14").passed).toBe(true);
  });

  it("passes the Alpine benchmark base", () => {
    expect(verdictOf("benchmark-alpine").passed).toBe(true);
  });

  it("passes images without OS packages, whatever their distro reads as", () => {
    asked.length = 0;
    expect(fixture("busybox").distro?.name).toBe("busybox");
    expect(verdictOf("busybox").passed).toBe(true);
    expect(verdictOf("hello-world").passed).toBe(true);
    expect(asked).toEqual([]);
  });
});

describe("osPackageCount", () => {
  const typed = (value: string, purl?: string) => ({
    purl,
    properties: [{ name: "syft:package:type", value }],
  });

  it("reads Syft's package type first, then the purl", () => {
    expect(
      osPackageCount({
        components: [
          typed("deb"),
          typed("rpm", "pkg:rpm/opensuse/bash@5.2"),
          typed("binary", "pkg:generic/busybox@1.38.0"),
          typed("npm", "pkg:npm/left-pad@1.3.0"),
        ],
      }),
    ).toBe(2);
  });

  it("counts deb, rpm, apk and alpm purls without a type", () => {
    expect(
      osPackageCount({
        components: [
          { purl: "pkg:deb/debian/zlib1g@1.3" },
          { purl: "pkg:rpm/opensuse/bash@5.2" },
          { purl: "pkg:apk/alpine/musl@1.2" },
          { purl: "pkg:alpm/arch/glibc@2.40" },
          { purl: "pkg:npm/left-pad@1.3.0" },
          { purl: "pkg:generic/busybox@1.38.0" },
          {},
        ],
      }),
    ).toBe(4);
    expect(osPackageCount({})).toBe(0);
  });
});

describe("distroQuery", () => {
  it("asks for major.minor, since Grype rejects a patch version", () => {
    expect(distroQuery(fixture("benchmark-alpine"))).toBe("alpine:3.24");
    expect(distroQuery(fixture("kali-no-distro"))).toBe("debian:2026.3");
    expect(distroQuery(fixture("kali-debian-14"))).toBe("debian:14");
  });

  it("asks for the name alone when there is no version", () => {
    expect(
      distroQuery({ ...report(), distro: { name: "debian", version: "" } }),
    ).toBe("debian");
  });

  it("skips an image with no OS release", () => {
    expect(
      distroQuery({ ...report(), distro: { name: "", version: "" } }),
    ).toBeNull();
    expect(distroQuery(report())).toBeNull();
  });
});

describe("hasDistroData", () => {
  const run =
    (status: number, stderr = "") =>
    () => ({ status, stderr });

  // A row would hit --limit, and Grype exits 1 with "query limit reached"
  // (fedora:44 has dated advisories).
  it("asks for no rows, so a distro with dated advisories still passes", () => {
    let args: string[] = [];
    hasDistroData("fedora:44", (a) => {
      args = a;
      return { status: 0, stderr: "" };
    });
    const after = args[args.indexOf("--published-after") + 1] ?? "";
    expect(new Date(after).getTime()).toBeGreaterThan(Date.now());
  });

  it("reads a successful search as data for the distro", () => {
    expect(hasDistroData("debian:14", run(0))).toBe(true);
  });

  it("reads 'OS not present' as no data", () => {
    expect(hasDistroData("debian:2026.3", run(1, NOT_PRESENT))).toBe(false);
  });

  it("throws on any other failure rather than guess", () => {
    expect(() =>
      hasDistroData(
        "debian:14",
        run(1, "database does not exist. Try 'grype db update'"),
      ),
    ).toThrow(/database does not exist/);
  });
});

describe("judge", () => {
  it("fails on a critical or high finding that has a fix", () => {
    const verdict = judge(
      report(match("Critical", "fixed"), match("High", "fixed")),
      null,
    );
    expect(verdict.passed).toBe(false);
    expect(verdict.failing).toHaveLength(2);
  });

  it("passes findings without a fix and lower severities with one", () => {
    const verdict = judge(
      report(
        match("Critical", "not-fixed"),
        match("High", "wont-fix"),
        match("Medium", "fixed"),
      ),
      null,
    );
    expect(verdict.passed).toBe(true);
    expect(verdict.counts.Critical).toEqual({ total: 1, fixable: 0 });
    expect(verdict.counts.Medium).toEqual({ total: 1, fixable: 1 });
  });

  it("does not count ignored findings against the image", () => {
    expect(judge(report(), null).passed).toBe(true);
  });

  it("counts .grype.yaml entries apart from Grype's default rules", () => {
    expect(judge(report(), null)).toMatchObject({
      accepted: 1,
      ignoredByDefault: 1,
    });
  });

  it("fails when Grype checked none of the image's OS packages", () => {
    expect(
      judge(
        report(),
        "Grype could not identify the OS of this image (1 OS packages)",
      ).passed,
    ).toBe(false);
  });
});

describe("summary", () => {
  const failing = judge(report(match("Critical", "fixed")), null);

  it("names each failing finding", () => {
    const text = summary("kali", failing);
    expect(text).toContain(
      "| CVE-Critical-fixed | Critical | lib 1.0.0 (deb) | 1.0.1 | /var/lib/dpkg/status |",
    );
  });

  it("redacted, counts the failing findings and gives the image's local command", () => {
    const text = summary("kali", failing, { redact: true });
    expect(text).toContain("1 critical or high findings have a fix.");
    expect(text).toContain("| Critical | 1 | 1 |");
    expect(text).toContain(
      "grype docker:image-scan/kali:local -c .grype.yaml --distro debian:14",
    );
    expect(text).toContain("-f container/Dockerfile");
    expect(text).not.toContain("CVE-Critical-fixed");
    expect(text).not.toContain("lib 1.0.0");
    expect(text).not.toContain("/var/lib/dpkg/status");
  });
});
