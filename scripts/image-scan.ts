#!/usr/bin/env bun
/**
 * The image scan (.github/workflows/image-scan.yml): which images a pull
 * request changes, and the verdict on each one's Grype report.
 *
 *   bun scripts/image-scan.ts plan --base <sha>
 *   IMAGE_NAME=<name> bun scripts/image-scan.ts verdict [--redact] <grype.json> <sbom.cdx.json>
 *
 * A finding fails the scan when it is critical or high and has a fix; Grype
 * has already moved findings accepted in .grype.yaml to `ignoredMatches`. The
 * scan also fails when the image has OS packages Grype checked none of, so the
 * verdict needs the run's SBOM, and `grype` on PATH with the scan's database.
 * `--redact`, for this public repo's Actions output, counts the findings and
 * prints the local command instead of naming them.
 * Rules: docs/agents/docker-images.md.
 *
 * pensarai/console has its own image-scan.ts, different on purpose: apex
 * scans the images a pull request changes, console each image digest a
 * deploy ships.
 */
import { spawnSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";

export interface Image {
  name: string;
  dockerfile: string;
  /** Build context, relative to the repository root. */
  context: string;
  /** Paths whose change rebuilds the image; a trailing `/` covers a folder. */
  inputs: string[];
  /** Grype's `--distro`, for an OS Grype does not map to its own data. */
  distro?: string;
}

const OFFSEC_SANDBOX = "src/core/agents/offSecAgent/tools/offsec-sandbox";
const OFFSEC_SANDBOX_LOCK = [
  `${OFFSEC_SANDBOX}/package.json`,
  `${OFFSEC_SANDBOX}/package-lock.json`,
];

export const IMAGES: Image[] = [
  {
    name: "kali",
    dockerfile: "container/Dockerfile",
    context: "container",
    inputs: ["container/Dockerfile"],
    // Kali rolling imports from Debian testing; Grype reads its os-release
    // as an unknown Debian version and would check no dpkg package.
    distro: "debian:14",
  },
  {
    name: "benchmark",
    dockerfile: "container/benchmark/Dockerfile",
    context: "container/benchmark",
    inputs: ["container/benchmark/Dockerfile"],
  },
  {
    name: "offsec-camoufox",
    dockerfile: `${OFFSEC_SANDBOX}/offsec-camoufox.Dockerfile`,
    context: OFFSEC_SANDBOX,
    inputs: [
      `${OFFSEC_SANDBOX}/offsec-camoufox.Dockerfile`,
      ...OFFSEC_SANDBOX_LOCK,
    ],
  },
  {
    name: "offsec-mcp-camoufox",
    dockerfile: `${OFFSEC_SANDBOX}/offsec-mcp-camoufox.Dockerfile`,
    context: OFFSEC_SANDBOX,
    inputs: [
      `${OFFSEC_SANDBOX}/offsec-mcp-camoufox.Dockerfile`,
      ...OFFSEC_SANDBOX_LOCK,
    ],
  },
];

// A change to what judges the scan rescans every image.
export const POLICY_FILES = [
  ".grype.yaml",
  "scripts/image-scan.ts",
  ".github/workflows/image-scan.yml",
] as const;

export const covers = (input: string, path: string) =>
  input.endsWith("/") ? path.startsWith(input) : path === input;

export function selectImages(changed: string[]): Image[] {
  if (
    changed.some((path) => (POLICY_FILES as readonly string[]).includes(path))
  )
    return IMAGES;
  return IMAGES.filter((image) =>
    changed.some((path) => image.inputs.some((input) => covers(input, path))),
  );
}

const SEVERITIES = [
  "Critical",
  "High",
  "Medium",
  "Low",
  "Negligible",
  "Unknown",
] as const;
const BLOCKING = new Set(["Critical", "High"]);

export interface GrypeMatch {
  vulnerability: {
    id: string;
    severity: string;
    fix: { state: string; versions: string[] };
  };
  artifact: {
    name: string;
    version: string;
    type: string;
    locations: { path: string }[];
  };
}

export interface GrypeReport {
  matches: GrypeMatch[];
  ignoredMatches?: (GrypeMatch & {
    appliedIgnoreRules?: { reason?: string }[];
  })[];
  descriptor: { version: string; db?: { status?: { built?: string } } };
  /** The OS release Grype read; an empty name means the image has none. */
  distro?: { name: string; version: string };
}

/** Grype's `--distro` for the report's OS, or null when the image has none. */
export function distroQuery(report: GrypeReport): string | null {
  const { name, version } = report.distro ?? {};
  if (!name) return null;
  // Grype rejects a patch version; the matcher resolves major.minor too.
  const release = version?.split(".").slice(0, 2).join(".");
  return release ? `${name}:${release}` : name;
}

type RunGrype = (args: string[]) => { status: number | null; stderr: string };

// The lookup must read the database the scan used.
const runGrype: RunGrype = (args) => {
  const res = spawnSync("grype", args, {
    encoding: "utf8",
    env: { ...process.env, GRYPE_DB_AUTO_UPDATE: "false" },
  });
  return { status: res.status, stderr: res.stderr || String(res.error ?? "") };
};

/** Whether Grype's database has advisories for the distro `query`. */
export function hasDistroData(query: string, run = runGrype): boolean {
  // A search needs a criterion besides --distro. A date after every advisory
  // matches no row, so it only resolves the OS: a row reaching --limit exits 1.
  const res = run([
    "db",
    "search",
    "--distro",
    query,
    "--published-after",
    "9999-01-01",
    "--limit",
    "1",
  ]);
  if (res.status === 0) return true;
  if (res.stderr.includes("OS not present")) return false;
  throw new Error(`grype db search --distro ${query} failed: ${res.stderr}`);
}

/** The CycloneDX SBOM Grype writes from the same run. */
export interface CycloneDx {
  components?: {
    purl?: string;
    properties?: { name: string; value: string }[];
  }[];
}

const OS_PACKAGE_TYPES = new Set(["deb", "rpm", "apk", "alpm"]);

type Component = NonNullable<CycloneDx["components"]>[number];

// Syft writes an OS package with no purl when it finds no OS release, but
// always records its type.
const packageType = (c: Component) =>
  c.properties?.find((p) => p.name === "syft:package:type")?.value ??
  /^pkg:([^/]+)\//.exec(c.purl ?? "")?.[1];

export const osPackageCount = (sbom: CycloneDx) =>
  (sbom.components ?? []).filter((c) =>
    OS_PACKAGE_TYPES.has(packageType(c) ?? ""),
  ).length;

/** Why Grype checked none of the image's OS packages, or null if it could. */
export function osCoverageGap(
  report: GrypeReport,
  sbom: CycloneDx,
  hasData: (query: string) => boolean = hasDistroData,
): string | null {
  const packages = osPackageCount(sbom);
  if (packages === 0) return null;
  const query = distroQuery(report);
  if (query === null)
    return `Grype could not identify the OS of this image (${packages} OS packages)`;
  if (hasData(query)) return null;
  return `Grype has no vulnerability data for ${query} (${packages} OS packages)`;
}

export interface Verdict {
  passed: boolean;
  failing: GrypeMatch[];
  counts: Record<string, { total: number; fixable: number }>;
  accepted: number;
  /** Ignored by Grype's own default rules, such as kernel headers. */
  ignoredByDefault: number;
  osGap: string | null;
  grypeVersion: string;
  dbBuilt: string | null;
}

export function judge(
  report: GrypeReport,
  osGap: string | null = null,
): Verdict {
  const counts = Object.fromEntries(
    SEVERITIES.map((s) => [s, { total: 0, fixable: 0 }]),
  ) as Verdict["counts"];
  const failing: GrypeMatch[] = [];
  for (const match of report.matches) {
    const { severity, fix } = match.vulnerability;
    const count = counts[severity] ?? counts.Unknown;
    count.total++;
    if (fix.state !== "fixed") continue;
    count.fixable++;
    if (BLOCKING.has(severity)) failing.push(match);
  }
  // Every .grype.yaml entry has a reason; Grype's default rules have none.
  const accepted = (report.ignoredMatches ?? []).filter((m) =>
    m.appliedIgnoreRules?.some((rule) => rule.reason),
  ).length;
  return {
    passed: failing.length === 0 && osGap === null,
    failing,
    counts,
    accepted,
    ignoredByDefault: (report.ignoredMatches?.length ?? 0) - accepted,
    osGap,
    grypeVersion: report.descriptor.version,
    dbBuilt: report.descriptor.db?.status?.built ?? null,
  };
}

const cell = (s: string) => s.replace(/[|\n]/g, " ");

const uncheckedOs = (osGap: string) =>
  `${osGap}, so it checked none of the image's OS packages.`;

/** How to see what a redacted summary leaves out: the scan, run locally. */
export function localCommand(name: string): string {
  const image = IMAGES.find((i) => i.name === name);
  if (!image)
    return "See docs/agents/docker-images.md to run the scan locally.";
  const distro = image.distro ? ` --distro ${image.distro}` : "";
  return [
    "Run the scan locally to see them (docs/agents/docker-images.md):",
    "",
    "```sh",
    `docker buildx build --platform linux/amd64 -f ${image.dockerfile} -t image-scan/${name}:local --load ${image.context}`,
    `grype docker:image-scan/${name}:local -c .grype.yaml${distro} -o json=r.json -o cyclonedx-json=sbom.cdx.json`,
    `IMAGE_NAME=${name} bun scripts/image-scan.ts verdict r.json sbom.cdx.json`,
    "```",
  ].join("\n");
}

/**
 * `redact` counts the failing findings instead of listing them: the scan
 * cannot tell what a PR introduced from what its base image already had.
 */
export function summary(
  image: string,
  verdict: Verdict,
  { redact = false }: { redact?: boolean } = {},
): string {
  const lines = [
    `### Image scan: \`${image}\` ${verdict.passed ? "passed" : "failed"}`,
    "",
    `Grype ${verdict.grypeVersion}, database built ${verdict.dbBuilt ?? "unknown"}. ${verdict.accepted} findings accepted in \`.grype.yaml\`, ${verdict.ignoredByDefault} ignored by Grype's default rules.`,
    "",
    "| Severity | Findings | With a fix |",
    "| --- | --- | --- |",
    ...SEVERITIES.filter((s) => verdict.counts[s].total).map(
      (s) =>
        `| ${s} | ${verdict.counts[s].total} | ${verdict.counts[s].fixable} |`,
    ),
  ];
  if (verdict.osGap)
    lines.push(
      "",
      `${uncheckedOs(verdict.osGap)} Point Grype at a release it has data for with \`--distro\` (the image's \`distro\` in \`IMAGES\`), or use a base image it supports (docs/agents/docker-images.md).`,
    );
  if (verdict.failing.length && redact) {
    lines.push(
      "",
      `${verdict.failing.length} critical or high findings have a fix. This repository's Actions output is public, so they are counted, not named. Fix them, or accept one in \`.grype.yaml\` with a reason.`,
      "",
      localCommand(image),
    );
  } else if (verdict.failing.length) {
    lines.push(
      "",
      `${verdict.failing.length} critical or high findings have a fix. Fix them, or accept one in \`.grype.yaml\` with a reason (docs/agents/docker-images.md).`,
      "",
      "| Vulnerability | Severity | Package | Fixed in | Path |",
      "| --- | --- | --- | --- | --- |",
      ...verdict.failing.map(
        ({ vulnerability: v, artifact: a }) =>
          `| ${v.id} | ${v.severity} | ${cell(`${a.name} ${a.version} (${a.type})`)} | ${cell(v.fix.versions.join(", "))} | ${cell(a.locations[0]?.path ?? "")} |`,
      ),
    );
  }
  return `${lines.join("\n")}\n`;
}

// Outside Actions (a local run) outputs are dropped and the summary is printed.
function setOutput(line: string) {
  if (process.env.GITHUB_OUTPUT)
    appendFileSync(process.env.GITHUB_OUTPUT, `${line}\n`);
}

function writeSummary(text: string) {
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, text);
  else console.log(text);
}

function changedFiles(base: string): string[] {
  const res = spawnSync("git", ["diff", "--name-only", `${base}...HEAD`], {
    encoding: "utf8",
  });
  if (res.status !== 0) throw new Error(`git diff failed: ${res.stderr}`);
  return res.stdout.split("\n").filter(Boolean);
}

function main([command, ...args]: string[]) {
  if (command === "plan" && args[0] === "--base" && args[1]) {
    const images = selectImages(changedFiles(args[1]));
    setOutput(
      `images=${JSON.stringify(images.map(({ inputs: _, ...image }) => ({ distro: "", ...image })))}`,
    );
    writeSummary(
      images.length
        ? `Image scan: ${images.map((i) => `\`${i.name}\``).join(", ")}\n`
        : "Image scan: no image inputs changed.\n",
    );
    return;
  }
  const redact = args[0] === "--redact";
  const files = redact ? args.slice(1) : args;
  if (command === "verdict" && files.length === 2) {
    const image = process.env.IMAGE_NAME ?? "image";
    const [report, sbom] = files.map((path) =>
      JSON.parse(readFileSync(path, "utf8")),
    ) as [GrypeReport, CycloneDx];
    const verdict = judge(report, osCoverageGap(report, sbom));
    writeSummary(summary(image, verdict, { redact }));
    if (verdict.osGap)
      console.log(
        `::error title=Image scan failed::${image}: ${uncheckedOs(verdict.osGap)} See the job summary.`,
      );
    if (verdict.failing.length)
      console.log(
        `::error title=Image scan failed::${image}: ${verdict.failing.length} critical or high findings have a fix. See the job summary.`,
      );
    if (!verdict.passed) process.exit(1);
    return;
  }
  throw new Error(
    "usage: image-scan.ts plan --base <sha> | image-scan.ts verdict [--redact] <grype.json> <sbom.cdx.json>",
  );
}

if (import.meta.main) main(process.argv.slice(2));
