import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, normalize } from "node:path";
import { describe, expect, it } from "vitest";
import { DOCKERFILE, parseDockerfile } from "./check-dockerfile-pins";
import {
  covers,
  type GrypeMatch,
  IMAGES,
  judge,
  POLICY_FILES,
  selectImages,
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
      copiedSources("scripts/offsec-camoufox.Dockerfile", "scripts"),
    ).toEqual([
      "scripts/offsec-sandbox/package.json",
      "scripts/offsec-sandbox/package-lock.json",
    ]);
  });
});

describe("selectImages", () => {
  const names = (changed: string[]) => selectImages(changed).map((i) => i.name);

  it("selects the images whose inputs changed", () => {
    expect(names(["container/Dockerfile"])).toEqual(["kali"]);
    expect(names(["scripts/offsec-sandbox/package-lock.json"])).toEqual([
      "offsec-camoufox",
      "offsec-mcp-camoufox",
    ]);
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

describe("judge", () => {
  it("fails on a critical or high finding that has a fix", () => {
    const verdict = judge(
      report(match("Critical", "fixed"), match("High", "fixed")),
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
    );
    expect(verdict.passed).toBe(true);
    expect(verdict.counts.Critical).toEqual({ total: 1, fixable: 0 });
    expect(verdict.counts.Medium).toEqual({ total: 1, fixable: 1 });
  });

  it("does not count ignored findings against the image", () => {
    expect(judge(report()).passed).toBe(true);
  });

  it("counts .grype.yaml entries apart from Grype's default rules", () => {
    expect(judge(report())).toMatchObject({ accepted: 1, ignoredByDefault: 1 });
  });
});
