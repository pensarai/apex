#!/usr/bin/env bun
/**
 * The image scan (.github/workflows/image-scan.yml): which images a pull
 * request changes, and the verdict on each one's Grype report.
 *
 *   bun scripts/image-scan.ts plan --base <sha>
 *   IMAGE_NAME=<name> bun scripts/image-scan.ts verdict <grype.json>
 *
 * A finding fails the scan when it is critical or high and has a fix; Grype
 * has already moved findings accepted in .grype.yaml to `ignoredMatches`.
 * Rules: docs/agents/docker-images.md.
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
    dockerfile: "scripts/offsec-camoufox.Dockerfile",
    context: "scripts",
    inputs: ["scripts/offsec-camoufox.Dockerfile", "scripts/offsec-sandbox/"],
  },
  {
    name: "offsec-mcp-camoufox",
    dockerfile: "scripts/offsec-mcp-camoufox.Dockerfile",
    context: "scripts",
    inputs: [
      "scripts/offsec-mcp-camoufox.Dockerfile",
      "scripts/offsec-sandbox/",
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
}

export interface Verdict {
  passed: boolean;
  failing: GrypeMatch[];
  counts: Record<string, { total: number; fixable: number }>;
  accepted: number;
  /** Ignored by Grype's own default rules, such as kernel headers. */
  ignoredByDefault: number;
  grypeVersion: string;
  dbBuilt: string | null;
}

export function judge(report: GrypeReport): Verdict {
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
    passed: failing.length === 0,
    failing,
    counts,
    accepted,
    ignoredByDefault: (report.ignoredMatches?.length ?? 0) - accepted,
    grypeVersion: report.descriptor.version,
    dbBuilt: report.descriptor.db?.status?.built ?? null,
  };
}

const cell = (s: string) => s.replace(/[|\n]/g, " ");

export function summary(image: string, verdict: Verdict): string {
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
  if (verdict.failing.length) {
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
  if (command === "verdict" && args.length === 1) {
    const image = process.env.IMAGE_NAME ?? "image";
    const verdict = judge(
      JSON.parse(readFileSync(args[0] as string, "utf8")) as GrypeReport,
    );
    writeSummary(summary(image, verdict));
    if (!verdict.passed) {
      console.log(
        `::error title=Image scan failed::${image}: ${verdict.failing.length} critical or high findings have a fix. See the job summary.`,
      );
      process.exit(1);
    }
    return;
  }
  throw new Error(
    "usage: image-scan.ts plan --base <sha> | image-scan.ts verdict <grype.json>",
  );
}

if (import.meta.main) main(process.argv.slice(2));
