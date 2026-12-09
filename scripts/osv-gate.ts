#!/usr/bin/env bun
/**
 * Fails a PR that introduces a dependency with a critical or high advisory, or
 * any malware advisory, in any gated lockfile (`GATED_LOCKFILES`), or whose
 * lockfile holds a registry package osv-scanner did not read.
 *
 * Every gated lockfile, from the head checkout and the base ref's copy, is
 * scanned offline in one `osv-scanner` run, so all of them match one advisory
 * database snapshot under the same exceptions. An advisory is introduced when
 * its id appears on a package in the head scan but not on that package in the
 * base scan, so moving to a less vulnerable version passes, and an advisory
 * published against an unchanged package is reported without blocking the PR
 * that happened to run. A lockfile the PR adds has no base, so all of its
 * advisories are introduced.
 *
 * The gate also reads each lockfile itself and fails when a registry package
 * in the head copy is missing from osv-scanner's result, since a package the
 * scanner never read is never matched against an advisory. A package hidden by
 * a `[[PackageOverrides]]` entry with `ignore = true` is excepted. A shortfall
 * in the base copy is a warning only.
 *
 * Severity is the OSV CVSS score: 9.0 and up is critical, 7.0 and up is high.
 * An introduced advisory with no score is a warning. Existing advisories and
 * the licenses of added packages (from the npm registry, so the dependency list
 * never goes to OSV or deps.dev) are reported only.
 *
 * Exceptions are `[[IgnoredVulns]]` entries in `osv-scanner.toml`, each with a
 * `reason`. Run `bun run check:osv-gate [--base <ref>]`; the base defaults to
 * the remote default branch (`origin/HEAD`). `--check-config` (`bun run
 * check:osv-config`, part of `bun run lint`) checks only the exception format.
 * `--full [--out <file>] [--json] [--redact]` reports every unaccepted
 * critical, high or malware advisory in every gated lockfile, for the daily and
 * deploy scans (.github/workflows/security-scan.yml). `--json` prints the
 * report as JSON instead of the summary, for automation running it locally.
 * `--redact`, for a public repo's Actions output, prints only counts. On the
 * PR gate, `--redact` keeps the detail of the advisories the PR introduces,
 * which its author needs, and shows only counts for those already in the
 * lockfile (`renderSummary`).
 */
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";

export type Severity = "critical" | "high" | "medium" | "low" | "unscored";

interface OsvVulnerability {
  id: string;
  aliases?: string[];
  summary?: string;
  affected?: {
    package?: { name?: string; ecosystem?: string };
    ranges?: { events?: Record<string, string>[] }[];
  }[];
}

interface OsvPackage {
  package: { name: string; version: string; ecosystem: string };
  vulnerabilities?: OsvVulnerability[];
  groups?: { ids: string[]; aliases?: string[]; max_severity?: string }[];
}

export interface OsvScan {
  results?: { source?: { path?: string }; packages?: OsvPackage[] }[] | null;
  /** Set by `scan`: packages the run's `[[PackageOverrides]]` ignores left out. */
  ignoredPackages?: Set<string>;
  /** Set by `scan`: the `[[IgnoredVulns]]` ids that hid a finding in the run. */
  ignoredVulns?: Set<string>;
}

export interface Finding {
  id: string;
  /** Every id and alias of the advisory group; matches it across scans. */
  aliases: string[];
  pkg: string;
  version: string;
  severity: Severity;
  score: number | null;
  malware: boolean;
  fixAvailable: boolean;
  /** The lowest fixed version above the locked one, or null. */
  fixedIn: string | null;
  summary: string;
}

const VERSION = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/;

/** Orders `x.y.z[-pre]` versions; null when either is not one. */
export function compareVersions(a: string, b: string): number | null {
  const x = VERSION.exec(a);
  const y = VERSION.exec(b);
  if (!x || !y) return null;
  for (let i = 1; i <= 3; i++) {
    const d = Number(x[i]) - Number(y[i]);
    if (d) return Math.sign(d);
  }
  // A prerelease sorts before its release.
  if (x[4] === y[4]) return 0;
  if (!x[4]) return 1;
  if (!y[4]) return -1;
  return comparePrerelease(x[4].split("."), y[4].split("."));
}

/** Semver: numeric identifiers by value and before text ones; a shorter list first. */
function comparePrerelease(a: string[], b: string[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const p = a[i];
    const q = b[i];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    const pNum = /^\d+$/.test(p);
    const qNum = /^\d+$/.test(q);
    if (pNum && qNum) {
      const d = Number(p) - Number(q);
      if (d) return Math.sign(d);
    } else if (pNum !== qNum) return pNum ? -1 : 1;
    else if (p !== q) return p < q ? -1 : 1;
  }
  return 0;
}

/**
 * The lowest fixed version above `version`: an advisory lists one fix per
 * release line (7.3.7, 6.4.4), and the nearest one is the smallest upgrade.
 */
export function nearestFix(version: string, fixed: string[]): string | null {
  const above = fixed.filter((f) => (compareVersions(f, version) ?? 0) > 0);
  above.sort((a, b) => compareVersions(a, b) ?? 0);
  return above[0] ?? null;
}

export interface GateResult {
  blocking: Finding[];
  warnings: Finding[];
  introduced: Finding[];
  existing: Finding[];
  addedPackages: string[];
}

export function severityOf(maxSeverity: string | undefined): {
  severity: Severity;
  score: number | null;
} {
  const score = maxSeverity ? Number(maxSeverity) : NaN;
  if (!Number.isFinite(score)) return { severity: "unscored", score: null };
  if (score >= 9) return { severity: "critical", score };
  if (score >= 7) return { severity: "high", score };
  if (score >= 4) return { severity: "medium", score };
  return { severity: "low", score };
}

function packagesOf(scan: OsvScan): OsvPackage[] {
  return (scan.results ?? []).flatMap((r) => r.packages ?? []);
}

export function findingsFromScan(scan: OsvScan): Finding[] {
  const findings: Finding[] = [];
  for (const p of packagesOf(scan)) {
    const vulns = new Map((p.vulnerabilities ?? []).map((v) => [v.id, v]));
    for (const group of p.groups ?? []) {
      const id = group.ids[0];
      if (!id)
        throw new Error(`osv-scanner group without an id on ${p.package.name}`);
      const vuln = vulns.get(id);
      const ids = [...group.ids, ...(group.aliases ?? [])];
      // An advisory can cover several packages, and every record in the group is
      // the same advisory: any record may list the fix, for this package only.
      const fixEvents = group.ids
        .flatMap((gid) => vulns.get(gid)?.affected ?? [])
        .filter(
          (a) =>
            a.package?.name === p.package.name &&
            (!a.package.ecosystem ||
              a.package.ecosystem === p.package.ecosystem),
        )
        .flatMap((a) => (a.ranges ?? []).flatMap((r) => r.events ?? []))
        .filter((e) => "fixed" in e);
      findings.push({
        id,
        aliases: ids,
        pkg: p.package.name,
        version: p.package.version,
        ...severityOf(group.max_severity),
        malware: ids.some((i) => i.startsWith("MAL-")),
        fixAvailable: fixEvents.length > 0,
        fixedIn: nearestFix(
          p.package.version,
          fixEvents.map((e) => e.fixed ?? ""),
        ),
        summary: vuln?.summary ?? "",
      });
    }
  }
  return findings;
}

export function packageVersions(scan: OsvScan): Set<string> {
  return new Set(
    packagesOf(scan).map((p) => `${p.package.name}@${p.package.version}`),
  );
}

const isBlocking = (f: Finding) =>
  f.malware || f.severity === "critical" || f.severity === "high";

export function compareScans(base: OsvScan, head: OsvScan): GateResult {
  // Two findings are the same advisory on the same package when any id or
  // alias matches: osv-scanner's group ids are only sorted, so the first id can
  // change between scans when the duplicate records that apply change.
  const same = (a: Finding, b: Finding) =>
    a.pkg === b.pkg && a.aliases.some((x) => b.aliases.includes(x));
  const baseFindings = findingsFromScan(base);
  const headFindings = findingsFromScan(head);
  const existing: Finding[] = [];
  const introduced: Finding[] = [];
  for (const h of headFindings) {
    const baseVersions = new Set(
      baseFindings.filter((b) => same(b, h)).map((b) => b.version),
    );
    if (baseVersions.has(h.version)) {
      existing.push(h);
      continue;
    }
    // A new affected version counts as existing only when it replaces an older
    // removed one: an upgrade still carrying the advisory passes, a downgrade
    // or an extra affected version is introduced. Walking the added versions
    // in ascending order, each consumes the smallest unconsumed removed version
    // it is newer than. Versions the gate cannot order are introduced too.
    const byVersion = (a: string, b: string) => compareVersions(a, b) ?? 0;
    const headVersions = new Set(
      headFindings.filter((x) => same(x, h)).map((x) => x.version),
    );
    const removed = [...baseVersions]
      .filter((v) => !headVersions.has(v))
      .sort(byVersion);
    const added = [...headVersions]
      .filter((v) => !baseVersions.has(v))
      .sort(byVersion);
    const upgrades = new Set<string>();
    for (const a of added) {
      const i = removed.findIndex((r) => (compareVersions(a, r) ?? 0) > 0);
      if (i === -1) continue;
      removed.splice(i, 1);
      upgrades.add(a);
    }
    (upgrades.has(h.version) ? existing : introduced).push(h);
  }
  const basePackages = packageVersions(base);
  return {
    introduced,
    existing,
    blocking: introduced.filter(isBlocking),
    warnings: introduced.filter(
      (f) => !isBlocking(f) && f.severity === "unscored",
    ),
    addedPackages: [...packageVersions(head)]
      .filter((p) => !basePackages.has(p))
      .sort(),
  };
}

type ConfigEntry = Record<string, string | boolean>;

export interface OsvConfig {
  IgnoredVulns: ConfigEntry[];
  PackageOverrides: ConfigEntry[];
}

/** The line without its comment; a `#` inside a quoted string is kept. */
function stripComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (quote === '"' && c === "\\") i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "#") return line.slice(0, i);
  }
  return line;
}

function parseValue(raw: string, where: string): string | boolean {
  if (raw.startsWith('"')) {
    const m = /^"((?:[^"\\]|\\.)*)"$/.exec(raw);
    if (!m) throw new Error(`${where}: cannot read the string ${raw}`);
    return JSON.parse(`"${m[1]}"`) as string;
  }
  if (raw.startsWith("'")) {
    const m = /^'([^']*)'$/.exec(raw);
    if (!m) throw new Error(`${where}: cannot read the string ${raw}`);
    return m[1] ?? "";
  }
  if (raw === "true") return true;
  if (raw === "false") return false;
  // Dates, numbers and one-line arrays are kept as text.
  return raw;
}

/**
 * The tables of osv-scanner.toml that can hide a finding. The file is held to
 * an allowlist so the gate reads it exactly as osv-scanner does: comments,
 * [[IgnoredVulns]] and [[PackageOverrides]] tables, and one-line `key = value`
 * entries inside them, with table and key names matched case-insensitively.
 * Anything else (a top-level key, another table, an inline table, a
 * multi-line value, a line it cannot read) is an error, never skipped, so an
 * exception cannot slip past the reason check.
 */
export function parseOsvConfig(toml: string): OsvConfig {
  const config: OsvConfig = { IgnoredVulns: [], PackageOverrides: [] };
  let current: ConfigEntry | null = null;
  toml.split("\n").forEach((raw, n) => {
    const line = stripComment(raw).trim();
    if (!line) return;
    const where = `osv-scanner.toml line ${n + 1}`;
    const header = /^\[\[\s*([A-Za-z]+)\s*\]\]$/.exec(line);
    if (header) {
      const name = header[1] ?? "";
      const table = (Object.keys(config) as (keyof OsvConfig)[]).find(
        (t) => t.toLowerCase() === name.toLowerCase(),
      );
      if (!table)
        throw new Error(`${where}: the gate does not check [[${name}]] tables`);
      current = {};
      config[table].push(current);
      return;
    }
    if (line.startsWith("["))
      throw new Error(
        `${where}: the gate cannot check "${line}"; use [[IgnoredVulns]] or [[PackageOverrides]] with one-line keys`,
      );
    const kv = /^([A-Za-z][\w.-]*)\s*=\s*(.+)$/.exec(line);
    if (!kv) throw new Error(`${where}: cannot read "${line}"`);
    const key = kv[1] ?? "";
    const value = kv[2] ?? "";
    if (value.startsWith('"""') || value.startsWith("'''"))
      throw new Error(`${where}: the gate cannot check multi-line strings`);
    // A top-level key can hold the same exceptions as an array of inline
    // tables (IgnoredVulns = [{ ... }]), so none is allowed.
    if (!current)
      throw new Error(
        `${where}: the gate allows no top-level settings; put exceptions in [[IgnoredVulns]] or [[PackageOverrides]] tables`,
      );
    // An inline table can spell an ignore many ways ({ "ignore" = true }, ...);
    // dotted keys can only spell it one way, which the gate checks exactly.
    if (value.startsWith("{"))
      throw new Error(
        `${where}: write dotted keys (vulnerability.ignore = true), not inline tables`,
      );
    // osv-scanner reads keys case-insensitively, so a repeated key (Ignore and
    // ignore) could let it read a value the reason check never saw.
    if (Object.hasOwn(current, key.toLowerCase()))
      throw new Error(`${where}: "${key}" is set twice in one entry`);
    current[key.toLowerCase()] = parseValue(value, where);
  });
  return config;
}

/** A package override hides findings when any of its keys ignores the package or its vulnerabilities. */
function overrideHides(override: ConfigEntry): boolean {
  // license.ignore only skips license checks; vulnerabilities are still reported.
  return override.ignore === true || override["vulnerability.ignore"] === true;
}

const hasReason = (entry: ConfigEntry) =>
  typeof entry.reason === "string" && entry.reason.trim() !== "";

/**
 * Every way osv-scanner.toml can hide a finding needs a reason: an ignored
 * advisory must also name it, and a package override that ignores the package
 * or its vulnerabilities is held to the same rule.
 */
export function invalidExceptions(config: OsvConfig): string[] {
  const ignored = config.IgnoredVulns.flatMap((e, i) => {
    const problems: string[] = [];
    if (typeof e.id !== "string" || !e.id)
      problems.push(`entry ${i + 1} has no id`);
    if (!hasReason(e))
      problems.push(
        `${typeof e.id === "string" ? e.id : `entry ${i + 1}`} has no reason`,
      );
    return problems;
  });
  const overrides = config.PackageOverrides.flatMap((o, i) =>
    overrideHides(o) && !hasReason(o)
      ? [
          `${typeof o.name === "string" ? o.name : `override ${i + 1}`} ignores vulnerabilities without a reason`,
        ]
      : [],
  );
  return [...ignored, ...overrides];
}

// The categories and date rules of .grype.yaml (scripts/check-grype-config.ts),
// so one exception format serves both scans. Keep the two in step.
export const EXCEPTION_CATEGORIES = [
  "offensive-tool",
  "build-tool",
  "false-positive",
  "no-upstream-fix",
  "no-fix",
  "release-age-wait",
] as const;
const WHOLE_PACKAGE_CATEGORIES = new Set(["offensive-tool", "build-tool"]);
const CATEGORY_REASON = new RegExp(`^(${EXCEPTION_CATEGORIES.join("|")}): \\S`);
const FIXED_IN = /\bfixed in \S+ (?:\d+:)?v?\d+(?:\.\d+)+/i;
const ARRIVES_WITH = /\barrives with \S/i;
const CLEARS_ON = /\bclears the wait on (\d{4}-\d{2}-\d{2})\b/i;
const REVISIT_BY = /\brevisit by (\d{4}-\d{2}-\d{2})\b/i;
const REVISIT_CATEGORIES = new Set(["no-upstream-fix", "no-fix"]);

const isDate = (value: string) => {
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value);
};

function reasonProblems(
  at: string,
  reason: unknown,
  wholePackage: boolean,
  today: string,
): string[] {
  if (typeof reason !== "string" || !CATEGORY_REASON.test(reason))
    return [
      `${at}: the reason must start with one of ${EXCEPTION_CATEGORIES.map((c) => `\`${c}:\``).join(", ")} and say why`,
    ];
  const category = reason.slice(0, reason.indexOf(":"));
  const problems: string[] = [];
  if (wholePackage && !WHOLE_PACKAGE_CATEGORIES.has(category))
    problems.push(
      `${at} hides every advisory on a package, which only \`offensive-tool\` and \`build-tool\` may do; accept each advisory in an [[IgnoredVulns]] entry`,
    );
  if (
    category === "no-upstream-fix" &&
    !(FIXED_IN.test(reason) && ARRIVES_WITH.test(reason))
  )
    problems.push(
      `${at}: the reason must name the fixed version ("fixed in <package> <version>") and the release that brings it ("arrives with <release>")`,
    );
  if (REVISIT_CATEGORIES.has(category)) {
    const revisit = REVISIT_BY.exec(reason)?.[1];
    if (!revisit || !isDate(revisit))
      problems.push(
        `${at}: the reason must say when to check again for a fix ("revisit by YYYY-MM-DD")`,
      );
    else if (revisit < today)
      problems.push(
        `${at} was due for a revisit on ${revisit}; check for a fix, then upgrade and remove the entry or set a new revisit date`,
      );
  }
  if (category === "release-age-wait") {
    const clears = CLEARS_ON.exec(reason)?.[1];
    if (!FIXED_IN.test(reason) || !clears || !isDate(clears))
      problems.push(
        `${at}: the reason must name the fixed version ("fixed in <package> <version>") and the date it clears the release-age wait ("clears the wait on YYYY-MM-DD")`,
      );
    else if (clears < today)
      problems.push(
        `${at} waited for a release that cleared the wait on ${clears}; land the upgrade and remove the entry`,
      );
  }
  return problems;
}

/**
 * The exception format `bun run lint` enforces (`--check-config`): every way
 * the file hides a finding has a reason that starts with its category, and a
 * `release-age-wait`, `no-upstream-fix` or `no-fix` entry fails after its
 * date. `today` is a UTC `YYYY-MM-DD`. Rules: docs/agents/dependencies.md.
 */
export function exceptionFormatProblems(
  config: OsvConfig,
  today = new Date().toISOString().slice(0, 10),
): string[] {
  const ignored = config.IgnoredVulns.flatMap((e, i) =>
    reasonProblems(
      typeof e.id === "string" && e.id ? e.id : `[[IgnoredVulns]] ${i + 1}`,
      e.reason,
      false,
      today,
    ),
  );
  const overrides = config.PackageOverrides.flatMap((o, i) =>
    overrideHides(o)
      ? reasonProblems(
          `[[PackageOverrides]] ${typeof o.name === "string" ? o.name : i + 1}`,
          o.reason,
          true,
          today,
        )
      : [],
  );
  return [...invalidExceptions(config), ...ignored, ...overrides];
}

/**
 * The exception problems the full scan fails on beyond `invalidExceptions`,
 * which it checks before scanning: chiefly an entry past its clears-the-wait or
 * revisit date, which would otherwise keep hiding the advisory once lint stops
 * running.
 */
export function fullScanExceptionProblems(
  config: OsvConfig,
  today = new Date().toISOString().slice(0, 10),
): string[] {
  const invalid = new Set(invalidExceptions(config));
  return exceptionFormatProblems(config, today)
    .filter((p) => !invalid.has(p))
    .map((p) => `\`osv-scanner.toml\` exception ${p}`);
}

const SEVERITY_ORDER: Severity[] = [
  "critical",
  "high",
  "unscored",
  "medium",
  "low",
];

/** Registry and advisory text is external: keep it inside one table cell. */
function tableCell(text: string): string {
  return text.replace(/\s*[\r\n]+\s*/g, " ").replace(/\|/g, "\\|");
}

function findingRows(findings: Finding[]): string[] {
  return [...findings]
    .sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
    )
    .map(
      (f) =>
        `| ${f.malware ? "malware" : f.severity}${f.score === null ? "" : ` (${f.score})`} | \`${f.pkg}@${f.version}\` | ${f.id} | ${f.fixAvailable ? "yes" : "no"} | ${tableCell(f.summary)} |`,
    );
}

function counts(findings: Finding[]): string {
  const by = new Map<string, Set<string>>();
  for (const f of findings) {
    const key = f.malware ? "malware" : f.severity;
    by.set(key, (by.get(key) ?? new Set()).add(`${f.pkg}\0${f.id}`));
  }
  const parts = ["malware", ...SEVERITY_ORDER]
    .filter((s) => by.has(s))
    .map((s) => `${by.get(s)!.size} ${s}`);
  return parts.length ? parts.join(", ") : "none";
}

const MAX_LISTED = 20;

function packageList(packages: string[]): string {
  const listed = packages.slice(0, MAX_LISTED).map((p) => `\`${p}\``);
  if (packages.length > MAX_LISTED)
    listed.push(`and ${packages.length - MAX_LISTED} more`);
  return listed.join(", ");
}

/** What osv-scanner read of each copy of a lockfile; `base` is null for a lockfile the PR adds. */
export interface LockfileCoverage {
  head: Coverage;
  base: Coverage | null;
}

function coverageLines(coverage: LockfileCoverage, lockfile: string): string[] {
  const { head, base } = coverage;
  const lines: string[] = [];
  if (head.missing.length) {
    lines.push(
      `**Blocked:** osv-scanner did not read ${head.missing.length} of the ${head.total} registry packages locked in \`${lockfile}\`, so they were never checked for advisories: ${packageList(head.missing)}. Check that the lockfile is one the package manager wrote, and the osv-scanner version.`,
    );
  } else {
    const hidden = head.hidden.length
      ? `, apart from ${head.hidden.length} that \`[[PackageOverrides]]\` entries hide with \`ignore = true\``
      : "";
    lines.push(
      `osv-scanner read all ${head.total} registry packages locked in \`${lockfile}\`${hidden}.`,
    );
  }
  if (head.other)
    lines.push(
      `${head.other} workspace, link, file or Git entries are not counted.`,
    );
  if (base === null)
    lines.push(
      `\`${lockfile}\` is new in this PR, so every advisory in it counts as introduced.`,
    );
  else if (base.missing.length)
    lines.push(
      `**Warning:** osv-scanner did not read ${base.missing.length} of the ${base.total} registry packages in the merge base's \`${lockfile}\`: ${packageList(base.missing)}. Advisories already on them may show as introduced by this PR.`,
    );
  return [lines.join(" "), ""];
}

/**
 * The PR gate's job summary. With `redact`, for a public repo, advisories
 * already in the lockfile are counted, never named: the PR's author needs the
 * detail of what the PR introduces, and the trunk's existing advisories do not
 * belong in a public log.
 */
export function renderSummary(
  result: GateResult,
  licenses: Map<string, string>,
  lockfile: string,
  coverage: LockfileCoverage,
  { redact = false }: { redact?: boolean } = {},
): string {
  const header =
    "| Severity | Package | Advisory | Fix | Summary |\n| --- | --- | --- | --- | --- |";
  const lines = [
    `## Vulnerable dependencies in \`${lockfile}\``,
    "",
    ...coverageLines(coverage, lockfile),
  ];
  if (result.blocking.length) {
    lines.push(
      `**Blocked:** this PR introduces ${result.blocking.length} critical, high or malware advisories in \`${lockfile}\`. Upgrade or remove the package, or add an \`[[IgnoredVulns]]\` entry with a \`reason\` to \`osv-scanner.toml\`.`,
      "",
      header,
      ...findingRows(result.blocking),
      "",
    );
  } else {
    lines.push(
      `No critical, high or malware advisories introduced in \`${lockfile}\`.`,
      "",
    );
  }
  const other = result.introduced.filter((f) => !result.blocking.includes(f));
  if (other.length) {
    lines.push(
      "### Other introduced advisories",
      "",
      header,
      ...findingRows(other),
      "",
    );
  }
  lines.push(
    "### Already in the lockfile",
    "",
    `Not blocking: ${counts(result.existing)}.`,
    "",
  );
  const existingSevere = result.existing.filter(isBlocking);
  if (existingSevere.length && redact) lines.push(REDACTED_DETAIL, "");
  else if (existingSevere.length) {
    lines.push(
      "<details><summary>Critical and high</summary>",
      "",
      header,
      ...findingRows(existingSevere),
      "",
      "</details>",
      "",
    );
  }
  if (result.addedPackages.length) {
    lines.push(
      `### Added packages (${result.addedPackages.length})`,
      "",
      "| Package | License |",
      "| --- | --- |",
      ...result.addedPackages.map(
        (p) => `| \`${p}\` | ${tableCell(licenses.get(p) ?? "not looked up")} |`,
      ),
      "",
    );
  }
  return lines.join("\n");
}

const MAX_LICENSE_LOOKUPS = 200;

export async function lookupLicenses(
  packages: string[],
  fetcher: typeof fetch = fetch,
  timeoutMs = 10_000,
): Promise<Map<string, string>> {
  const licenses = new Map<string, string>();
  const queue = packages.slice(0, MAX_LICENSE_LOOKUPS);
  const worker = async () => {
    for (let p = queue.shift(); p !== undefined; p = queue.shift()) {
      const at = p.lastIndexOf("@");
      const name = p.slice(0, at);
      const version = p.slice(at + 1);
      const url = `https://registry.npmjs.org/${name.replace("/", "%2f")}/${encodeURIComponent(version)}`;
      try {
        // A stalled registry must not hold up the verdict; the body read shares the deadline.
        const res = await fetcher(url, {
          signal: AbortSignal.timeout(timeoutMs),
        });
        if (!res.ok) {
          licenses.set(p, `unknown (registry ${res.status})`);
          continue;
        }
        const meta = (await res.json()) as {
          license?: string | { type?: string };
        };
        const license =
          typeof meta.license === "string" ? meta.license : meta.license?.type;
        licenses.set(p, license || "none declared");
      } catch {
        // Report-only: a registry failure leaves the license unknown and the gate unchanged.
        licenses.set(p, "unknown (registry unreachable)");
      }
    }
  };
  await Promise.all(Array.from({ length: 8 }, worker));
  return licenses;
}

/** Every lockfile the gate checks. A new lockfile is gated by adding it here. */
export const GATED_LOCKFILES = [
  "bun.lock",
  // Installed with `npm ci` into the offsec Camoufox sandbox images.
  "src/core/agents/offSecAgent/tools/offsec-sandbox/package-lock.json",
];

function git(args: string[]): string {
  const res = spawnSync("git", args, {
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  if (res.status !== 0)
    throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout;
}

/**
 * `download` refreshes the local advisory database. Only the first scan does it,
 * so every scan in one run compares against the same snapshot.
 */
function scan(
  lockfiles: string[],
  { config, download = false }: { config?: string; download?: boolean } = {},
): OsvScan {
  const args = [
    "scan",
    "source",
    // Full offline mode: only the advisory database download touches the
    // network; no other scanner feature can send the dependency list anywhere.
    "--offline",
    ...(download ? ["--download-offline-databases"] : []),
    "--all-packages",
    "--format",
    "json",
    ...lockfiles.flatMap((l) => ["-L", l]),
    ...(config ? ["--config", config] : []),
  ];
  const res = spawnSync("osv-scanner", args, {
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  });
  if (res.error)
    throw new Error(`osv-scanner could not run: ${res.error.message}`);
  // 0: nothing found, 1: vulnerabilities found. Anything else is a failed scan.
  if (res.status !== 0 && res.status !== 1)
    throw new Error(
      `osv-scanner failed on ${lockfiles.join(", ")} (exit ${res.status}): ${res.stderr}`,
    );
  const scanned = JSON.parse(res.stdout) as OsvScan;
  scanned.ignoredPackages = ignoredPackagesFrom(res.stderr);
  scanned.ignoredVulns = ignoredVulnsFrom(res.stderr);
  return scanned;
}

/**
 * The `[[IgnoredVulns]]` ids osv-scanner logs as hiding a finding ("<id> and
 * 1 alias have been filtered out because: …"), upper-cased. The scanner logs
 * the id as the entry spells it, even when it matched an alias.
 */
export function ignoredVulnsFrom(log: string | undefined): Set<string> {
  const ignored = new Set<string>();
  for (const line of (log ?? "").split("\n")) {
    const m =
      /^(\S+) (?:and \d+ alias(?:es)? )?(?:has|have) been filtered out because:/.exec(
        line.trim(),
      );
    if (m) ignored.add(m[1].toUpperCase());
  }
  return ignored;
}

/**
 * The `[[IgnoredVulns]]` entries that hid nothing in a scan of every gated
 * lockfile: the advisory was fixed or withdrawn, so the entry can go.
 * Reported, never failed on. None when osv-scanner did not read every locked
 * package (`fullyRead` false): an entry for an unread one could not have
 * matched, and the unread packages already fail the scan.
 */
export function staleExceptions(
  config: OsvConfig,
  ignored: Set<string>,
  fullyRead: boolean,
): string[] {
  if (!fullyRead) return [];
  return config.IgnoredVulns.flatMap((e) =>
    typeof e.id === "string" && !ignored.has(e.id.toUpperCase()) ? [e.id] : [],
  );
}

/**
 * The npm packages osv-scanner logs as dropped by a `[[PackageOverrides]]`
 * ignore ("Package npm/<name>/<version> has been filtered out because: …"),
 * as `name@version`. The scanner applies its own override rules (regex names,
 * groups, expiry), so the gate takes its word rather than repeating them. A
 * log line it does not recognize excuses nothing, so the gate fails closed.
 */
export function ignoredPackagesFrom(log: string | undefined): Set<string> {
  const ignored = new Set<string>();
  for (const line of (log ?? "").split("\n")) {
    const m =
      /^Package npm\/(.+)\/([^/\s]+) has been filtered out because:/.exec(
        line.trim(),
      );
    if (m) ignored.add(`${m[1]}@${m[2]}`);
  }
  return ignored;
}

/**
 * Splits a scan of several lockfiles into one scan per lockfile, in order.
 * osv-scanner names each result by the path it was given and leaves out a
 * lockfile with no packages, so a missing or unknown source fails the gate
 * rather than reading as a lockfile with no findings. The exception is a
 * lockfile in `empty`, which the caller read and found to lock no registry
 * packages. osv-scanner reports Windows paths with forward slashes, so both
 * sides are compared that way.
 */
export function splitBySource(
  scan: OsvScan,
  lockfiles: string[],
  empty: ReadonlySet<string> = new Set(),
): OsvScan[] {
  const slashed = (path = "") => path.replaceAll("\\", "/");
  const results = scan.results ?? [];
  for (const r of results)
    if (!lockfiles.some((l) => slashed(l) === slashed(r.source?.path)))
      throw new Error(
        `osv-scanner returned results for an unexpected source: ${r.source?.path}`,
      );
  return lockfiles.map((path) => {
    const own = results.filter(
      (r) => slashed(r.source?.path) === slashed(path),
    );
    if (!own.length && !empty.has(path))
      throw new Error(`osv-scanner returned no results for ${path}`);
    return { results: own };
  });
}

/**
 * A gated lockfile's copies and their contents; `base` and `baseText` are
 * null for a lockfile the PR adds.
 */
export interface LockfilePair {
  base: string | null;
  head: string;
  baseText: string | null;
  headText: string;
}

export interface GatedScan {
  base: OsvScan;
  head: OsvScan;
  result: GateResult;
  /** Packages the run's exceptions left out (`ignoredPackagesFrom`). */
  ignored: Set<string>;
}

/**
 * Scans every gated lockfile and its base copy together, then compares each
 * pair. A lockfile the PR adds is compared against an empty scan, so every
 * advisory in it is introduced.
 */
export function scanAndCompare(
  pairs: LockfilePair[],
  config: string,
  scanner: typeof scan = scan,
): GatedScan[] {
  // One run over every lockfile: all sides honor the exceptions (a finding
  // hidden only on the head would read as a version the PR removed), match
  // against one database snapshot, and load every ecosystem any one uses.
  const copies = pairs.flatMap((p) =>
    p.base
      ? [
          { path: p.base, text: p.baseText! },
          { path: p.head, text: p.headText },
        ]
      : [{ path: p.head, text: p.headText }],
  );
  const lockfiles = copies.map((c) => c.path);
  // osv-scanner leaves out a lockfile with no registry packages, and exits
  // 128 when none it was given holds one.
  const empty = new Set(
    copies
      .filter((c) => lockedPackages(c.path, c.text).registry.size === 0)
      .map((c) => c.path),
  );
  const toScan = lockfiles.filter((l) => !empty.has(l));
  const scanned: OsvScan = toScan.length
    ? scanner(toScan, { config, download: true })
    : { results: [] };
  const scans = splitBySource(scanned, lockfiles, empty);
  const ignored = scanned.ignoredPackages ?? new Set<string>();
  return pairs.map((p) => {
    const base: OsvScan = p.base ? scans.shift()! : { results: [] };
    const head = scans.shift()!;
    return { base, head, result: compareScans(base, head), ignored };
  });
}

/**
 * bun.lock is JSON that allows trailing commas. Drops each comma that only
 * precedes a closing bracket, outside strings, then parses it as JSON.
 */
export function parseJsonWithTrailingCommas(text: string): unknown {
  const out: string[] = [];
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (inString) {
      if (c === "\\") {
        out.push(c, text[i + 1] ?? "");
        i++;
        continue;
      }
      if (c === '"') inString = false;
    } else if (c === '"') inString = true;
    else if (c === ",") {
      let j = i + 1;
      while (j < text.length && " \t\r\n".includes(text[j]!)) j++;
      if (text[j] === "}" || text[j] === "]") continue;
    }
    out.push(c);
  }
  return JSON.parse(out.join(""));
}

// A version a registry package can have. Anything else in a lockfile entry is
// a workspace, link, file, Git or tarball dependency, which osv-scanner reports
// under another name or with no version, or an entry the gate cannot read.
const REGISTRY_VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;
// Bun writes a local tarball as a bare path: ./x.tgz, ../x.tgz or /x.tgz.
const BUN_NOT_REGISTRY =
  /^(?:workspace:|link:|file:|root:|git\+|git:|github:|https?:|\.{1,2}\/|\/)/;
const NPM_NOT_REGISTRY = /^(?:git\+|git:|github:|file:)/;

export interface LockedPackages {
  /** Registry packages as `name@version`, each once. */
  registry: Set<string>;
  /** Workspace, link, file, Git and tarball entries, not checked. */
  other: number;
}

/**
 * The registry packages a lockfile holds, read without osv-scanner so the gate
 * can check what the scanner read. Each name and version is counted once, as
 * osv-scanner lists it, however many places it is installed. An entry the gate
 * cannot read fails the gate.
 *
 * - bun.lock: each `packages` entry is an array whose first item is the
 *   resolved `name@version`. An npm alias already resolves to the real name.
 * - package-lock.json: each `packages` key is an install path. The root `""`,
 *   links, and workspace or out-of-tree targets (keys without `node_modules/`)
 *   are not registry packages; the name is the entry's `name` (an alias) or
 *   the path after the last `node_modules/`.
 */
export function lockedPackages(path: string, text: string): LockedPackages {
  const isBun = basename(path) === "bun.lock";
  if (!isBun && basename(path) !== "package-lock.json")
    throw new Error(
      `${path}: the gate reads bun.lock and package-lock.json only`,
    );
  const lock = (
    isBun ? parseJsonWithTrailingCommas(text) : JSON.parse(text)
  ) as {
    packages?: unknown;
  } | null;
  const packages = lock?.packages;
  if (!packages || typeof packages !== "object" || Array.isArray(packages))
    throw new Error(`${path} has no packages map the gate can read`);
  const registry = new Set<string>();
  let other = 0;
  for (const [key, entry] of Object.entries(
    packages as Record<string, unknown>,
  )) {
    if (isBun) {
      const id: unknown = Array.isArray(entry) ? entry[0] : undefined;
      const at = typeof id === "string" ? id.indexOf("@", 1) : -1;
      if (typeof id !== "string" || at < 1)
        throw new Error(`${path}: cannot read the package entry "${key}"`);
      const version = id.slice(at + 1);
      if (REGISTRY_VERSION.test(version)) registry.add(id);
      else if (BUN_NOT_REGISTRY.test(version)) other++;
      else
        throw new Error(`${path}: cannot read the version of "${key}" (${id})`);
      continue;
    }
    if (key === "") continue;
    if (!entry || typeof entry !== "object")
      throw new Error(`${path}: cannot read the package entry "${key}"`);
    const e = entry as {
      name?: unknown;
      version?: unknown;
      resolved?: unknown;
      link?: unknown;
    };
    const at = key.lastIndexOf("node_modules/");
    if (
      e.link === true ||
      at === -1 ||
      (typeof e.resolved === "string" && NPM_NOT_REGISTRY.test(e.resolved))
    ) {
      other++;
      continue;
    }
    const name =
      typeof e.name === "string"
        ? e.name
        : key.slice(at + "node_modules/".length);
    if (typeof e.version !== "string" || !REGISTRY_VERSION.test(e.version))
      throw new Error(
        `${path}: cannot read the version of "${key}" (${String(e.version)})`,
      );
    registry.add(`${name}@${e.version}`);
  }
  return { registry, other };
}

export interface Coverage {
  /** Registry packages the lockfile holds. */
  total: number;
  /** Entries not checked: workspace, link, file, Git and tarball. */
  other: number;
  /** Registry packages osv-scanner did not read. */
  missing: string[];
  /** Registry packages a `[[PackageOverrides]]` ignore left out on purpose. */
  hidden: string[];
}

/**
 * Locked registry packages missing from osv-scanner's result for that
 * lockfile. A package the scanner never read was never matched against an
 * advisory, so its advisories cannot block. Packages the scanner says a
 * `[[PackageOverrides]]` ignore left out (`ignored`) are returned as `hidden`
 * instead; the gate already requires their reason.
 */
export function unreadPackages(
  locked: LockedPackages,
  scan: OsvScan,
  ignored: Set<string>,
): Coverage {
  const read = packageVersions(scan);
  const missing: string[] = [];
  const hidden: string[] = [];
  for (const p of [...locked.registry].sort()) {
    if (read.has(p)) continue;
    (ignored.has(p) ? hidden : missing).push(p);
  }
  return { total: locked.registry.size, other: locked.other, missing, hidden };
}

const DEPENDENCY_FIELDS = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
] as const;

/**
 * The installed copies, as `name@version`, of the packages a manifest in the
 * lockfile asks for by name: bun.lock's `workspaces`, or the root and workspace
 * entries (keys without `node_modules/`) of a package-lock.json. Anything else
 * is transitive, including another copy of a direct dependency nested under a
 * package that pins it, which upgrading the manifest leaves where it is.
 */
export function directDependencies(path: string, text: string): Set<string> {
  const isBun = basename(path) === "bun.lock";
  const lock = (
    isBun ? parseJsonWithTrailingCommas(text) : JSON.parse(text)
  ) as Record<string, unknown>;
  const packages = (lock.packages ?? {}) as Record<string, unknown>;
  const manifests: [string, Record<string, unknown>][] = (
    isBun
      ? Object.entries((lock.workspaces ?? {}) as Record<string, unknown>)
      : Object.entries(packages).filter(
          ([key]) => !key.includes("node_modules/"),
        )
  ).flatMap(([key, m]) =>
    m && typeof m === "object" ? [[key, m as Record<string, unknown>]] : [],
  );
  // A workspace's own copy of a dependency if it has one, else the hoisted copy.
  const installed = (
    workspace: string,
    manifest: Record<string, unknown>,
    name: string,
  ): string | undefined => {
    if (isBun) {
      const own =
        workspace && typeof manifest.name === "string"
          ? packages[`${manifest.name}/${name}`]
          : undefined;
      const entry = own ?? packages[name];
      const id: unknown = Array.isArray(entry) ? entry[0] : undefined;
      return typeof id === "string" ? id : undefined;
    }
    const entry = ((workspace
      ? packages[`${workspace}/node_modules/${name}`]
      : undefined) ?? packages[`node_modules/${name}`]) as
      | { name?: unknown; version?: unknown }
      | undefined;
    if (typeof entry?.version !== "string") return undefined;
    return `${typeof entry.name === "string" ? entry.name : name}@${entry.version}`;
  };
  const direct = new Set<string>();
  for (const [workspace, manifest] of manifests)
    for (const field of DEPENDENCY_FIELDS) {
      const deps = manifest[field];
      if (!deps || typeof deps !== "object") continue;
      for (const name of Object.keys(deps)) {
        const copy = installed(workspace, manifest, name);
        if (copy) direct.add(copy);
      }
    }
  return direct;
}

/** What most likely clears a finding, for the findings issue. */
export type LikelyFix =
  | "remove"
  | "upgrade"
  | "override"
  | "major-bump"
  | "accept"
  | "no-fix";

export function likelyFix(finding: Finding, direct: boolean): LikelyFix {
  if (finding.malware) return "remove";
  if (!finding.fixAvailable) return "no-fix";
  // A fix exists, but not in a release above the locked version.
  if (!finding.fixedIn) return "accept";
  const [major, minor] = finding.version.split(".").map(Number);
  const [fixMajor, fixMinor] = finding.fixedIn
    .replace(/^v/, "")
    .split(".")
    .map(Number);
  // Below 1.0.0 a minor is a breaking release.
  if (fixMajor !== major || (major === 0 && fixMinor !== minor))
    return "major-bump";
  return direct ? "upgrade" : "override";
}

/** One unaccepted critical, high or malware advisory the full scan found. */
export interface FullScanFinding {
  lockfile: string;
  package: string;
  version: string;
  advisory: string;
  aliases: string[];
  severity: Severity | "malware";
  score: number | null;
  fixedIn: string | null;
  direct: boolean;
  fix: LikelyFix;
  summary: string;
}

/** What `--full --out` writes for scripts/security-findings.ts. */
export interface FullScanReport {
  scanner: "osv";
  lockfiles: string[];
  findings: FullScanFinding[];
  /** Why part of a lockfile was not checked, or an exception that no longer holds; each fails the scan. */
  problems: string[];
  /** `[[IgnoredVulns]]` ids that hid no finding in this scan; reported, never failed on. */
  staleExceptions: string[];
}

/** `direct` holds the installed copies of direct dependencies (`directDependencies`). */
export function fullScanFindings(
  scan: OsvScan,
  lockfile: string,
  direct: Set<string>,
): FullScanFinding[] {
  return findingsFromScan(scan)
    .filter(isBlocking)
    .map((f) => {
      const isDirect = direct.has(`${f.pkg}@${f.version}`);
      return {
        lockfile,
        package: f.pkg,
        version: f.version,
        advisory: f.id,
        aliases: [...new Set(f.aliases)],
        severity: f.malware ? "malware" : f.severity,
        score: f.score,
        fixedIn: f.fixedIn,
        direct: isDirect,
        fix: likelyFix(f, isDirect),
        summary: f.summary,
      };
    });
}

export function renderFullSummary(report: FullScanReport): string {
  const lines = [
    "## Full OSV scan",
    "",
    `Every lockfile in \`GATED_LOCKFILES\`: ${report.lockfiles.map((l) => `\`${l}\``).join(", ")}.`,
    "",
  ];
  for (const p of report.problems) lines.push(`**Not checked:** ${p}`, "");
  if (!report.findings.length)
    lines.push("No unaccepted critical, high or malware advisories.", "");
  else
    lines.push(
      `**${report.findings.length} unaccepted critical, high or malware advisories.** Fix each (upgrade, \`overrides\` pin or major bump), or accept it in \`osv-scanner.toml\` with its category (docs/agents/dependencies.md).`,
      "",
      "| Severity | Lockfile | Package | Advisory | Fixed in | Likely fix |",
      "| --- | --- | --- | --- | --- | --- |",
      ...report.findings.map(
        (f) =>
          `| ${f.severity}${f.score === null ? "" : ` (${f.score})`} | \`${f.lockfile}\` | \`${f.package}@${f.version}\` | ${f.advisory} | ${f.fixedIn ?? "none"} | ${f.fix} |`,
      ),
      "",
    );
  if (report.staleExceptions.length)
    lines.push(`${STALE_NOTE}: ${report.staleExceptions.join(", ")}.`, "");
  return lines.join("\n");
}

const STALE_NOTE =
  "Stale `osv-scanner.toml` entries, which hid no finding in this scan and can be removed (information only)";

export const REDACTED_DETAIL =
  "This repository's Actions output is public, so the details are left out. Run `bun scripts/security-findings.ts --local` (docs/agents/dependencies.md) to see them.";

/**
 * The summary for a public repo's Actions output: counts only, never an
 * advisory, package or path. The detail comes from running the scan locally.
 */
export function renderRedactedFullSummary(report: FullScanReport): string {
  const failed = report.findings.length || report.problems.length;
  return [
    `## Full OSV scan: ${failed ? "fail" : "pass"}`,
    "",
    `${report.findings.length} unaccepted critical, high or malware advisories; ${report.problems.length} lockfiles not fully read or exceptions past their date or format.`,
    "",
    ...(report.staleExceptions.length
      ? [
          `${report.staleExceptions.length} stale \`osv-scanner.toml\` entries hid no finding in this scan and can be removed (information only).`,
          "",
        ]
      : []),
    ...(failed || report.staleExceptions.length ? [REDACTED_DETAIL, ""] : []),
  ].join("\n");
}

/**
 * `--full`: every unaccepted critical, high or malware advisory in every gated
 * lockfile, not only those a PR adds, for the daily scan and the staging
 * deploy (.github/workflows/security-scan.yml). Same scanner, offline mode,
 * fresh database and exceptions as the PR gate. Fails on a finding, when
 * osv-scanner did not read a locked registry package, or when an exception is
 * past its date or out of format.
 */
async function fullScan({
  out,
  json,
  redact,
}: {
  out: string | undefined;
  json: boolean;
  redact: boolean;
}): Promise<void> {
  let report: FullScanReport;
  try {
    report = fullScanReport();
  } catch (err) {
    // A scanner error can quote the lockfile or osv-scanner's log, which name packages.
    if (!redact) throw err;
    console.log(`::error title=OSV scan did not complete::${REDACTED_DETAIL}`);
    process.exit(2);
  }
  if (out) writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`);
  const failed = report.findings.length > 0 || report.problems.length > 0;
  if (json) {
    console.log(JSON.stringify(report, null, 2));
    if (failed) process.exit(1);
    return;
  }
  const summary = redact
    ? renderRedactedFullSummary(report)
    : renderFullSummary(report);
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
  if (redact) {
    if (failed)
      console.log(
        `::error title=OSV scan failed::${report.findings.length} unaccepted advisories, ${report.problems.length} lockfiles not fully read or exceptions past their date or format. ${REDACTED_DETAIL}`,
      );
  } else {
    for (const f of report.findings)
      console.log(
        `::error file=${f.lockfile},title=Vulnerable dependency::${f.package}@${f.version} ${f.advisory} (${f.severity})`,
      );
    for (const p of report.problems)
      console.log(`::error title=Not checked::${p}`);
  }
  if (failed) process.exit(1);
}

function fullScanReport(): FullScanReport {
  const root = git(["rev-parse", "--show-toplevel"]).trim();
  process.chdir(root);
  const config = resolve("osv-scanner.toml");
  const osvConfig = parseOsvConfig(readFileSync(config, "utf8"));
  const problems = invalidExceptions(osvConfig);
  if (problems.length)
    throw new Error(`osv-scanner.toml: ${problems.join("; ")}`);
  const texts = GATED_LOCKFILES.map((l) => readFileSync(l, "utf8"));
  const paths = GATED_LOCKFILES.map((l) => resolve(l));
  const empty = new Set(
    paths.filter(
      (_, i) =>
        lockedPackages(GATED_LOCKFILES[i]!, texts[i]!).registry.size === 0,
    ),
  );
  const toScan = paths.filter((p) => !empty.has(p));
  // osv-scanner exits 128 when no lockfile it was given holds a package.
  const scanned: OsvScan = toScan.length
    ? scan(toScan, { config, download: true })
    : { results: [] };
  const scans = splitBySource(scanned, paths, empty);
  const report: FullScanReport = {
    scanner: "osv",
    lockfiles: GATED_LOCKFILES,
    findings: [],
    problems: fullScanExceptionProblems(osvConfig),
    staleExceptions: [],
  };
  let fullyRead = true;
  GATED_LOCKFILES.forEach((lockfile, i) => {
    const text = texts[i]!;
    const coverage = unreadPackages(
      lockedPackages(lockfile, text),
      scans[i]!,
      scanned.ignoredPackages ?? new Set(),
    );
    if (coverage.missing.length) {
      fullyRead = false;
      report.problems.push(
        `osv-scanner did not read ${coverage.missing.length} of the ${coverage.total} registry packages locked in \`${lockfile}\`: ${packageList(coverage.missing)}.`,
      );
    }
    report.findings.push(
      ...fullScanFindings(
        scans[i]!,
        lockfile,
        directDependencies(lockfile, text),
      ),
    );
  });
  report.staleExceptions = staleExceptions(
    osvConfig,
    scanned.ignoredVulns ?? new Set(),
    fullyRead,
  );
  return report;
}

/** The trunk as the remote names it (`origin/staging` today), never hardcoded. */
function defaultBranchRef(): string {
  const res = spawnSync(
    "git",
    ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
    { encoding: "utf8" },
  );
  if (res.status !== 0)
    throw new Error(
      "Cannot tell the default branch: origin/HEAD is not set. Run `git remote set-head origin --auto`, or pass --base <ref>.",
    );
  return res.stdout.trim();
}

/** `--check-config`, run by `bun run lint`: the exception format, without a scan. */
function checkConfig(): void {
  const root = git(["rev-parse", "--show-toplevel"]).trim();
  let problems: string[];
  try {
    problems = exceptionFormatProblems(
      parseOsvConfig(readFileSync(join(root, "osv-scanner.toml"), "utf8")),
    );
  } catch (err) {
    problems = [err instanceof Error ? err.message : String(err)];
  }
  if (!problems.length) {
    console.log(
      "osv-gate --check-config: OK — every exception has a categorized reason.",
    );
    return;
  }
  for (const p of problems) console.log(`::error file=osv-scanner.toml::${p}.`);
  console.error(
    `osv-gate --check-config: ${problems.length} problems. See docs/agents/dependencies.md.`,
  );
  process.exit(1);
}

async function main(): Promise<void> {
  if (process.argv.includes("--check-config")) return checkConfig();
  if (process.argv.includes("--full")) {
    const outArg = process.argv.indexOf("--out");
    return fullScan({
      out: outArg === -1 ? undefined : process.argv[outArg + 1],
      json: process.argv.includes("--json"),
      redact: process.argv.includes("--redact"),
    });
  }
  const redact = process.argv.includes("--redact");
  const baseArg = process.argv.indexOf("--base");
  const baseRef =
    baseArg === -1 ? defaultBranchRef() : process.argv[baseArg + 1];
  if (!baseRef) throw new Error("--base needs a ref");
  const root = git(["rev-parse", "--show-toplevel"]).trim();
  process.chdir(root);

  const config = resolve("osv-scanner.toml");
  let problems: string[];
  try {
    problems = invalidExceptions(parseOsvConfig(readFileSync(config, "utf8")));
  } catch (err) {
    // A config the gate cannot read is a failed gate, reported where it points.
    console.log(
      `::error file=osv-scanner.toml::${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }
  if (problems.length) {
    for (const p of problems)
      console.log(`::error file=osv-scanner.toml::Exception ${p}`);
    process.exit(1);
  }

  const mergeBase = git(["merge-base", baseRef, "HEAD"]).trim();
  const baseDir = mkdtempSync(join(tmpdir(), "osv-gate-base-"));
  let gated: {
    lockfile: string;
    result: GateResult;
    coverage: LockfileCoverage;
  }[];
  try {
    const pairs = GATED_LOCKFILES.map((lockfile, i) => {
      const headText = readFileSync(lockfile, "utf8");
      const baseText = gitFileAt(mergeBase, lockfile);
      let base: string | null = null;
      if (baseText !== null) {
        // Same file name as the head lockfile, which is how osv-scanner picks its parser.
        mkdirSync(join(baseDir, String(i)));
        base = join(baseDir, String(i), basename(lockfile));
        writeFileSync(base, baseText);
      }
      // Absolute paths: osv-scanner reports each result under the path it was given.
      return { lockfile, headText, baseText, base, head: resolve(lockfile) };
    });
    gated = scanAndCompare(pairs, config).map((scanned, i) => {
      const { lockfile, headText, baseText } = pairs[i]!;
      return {
        lockfile,
        result: scanned.result,
        coverage: {
          head: unreadPackages(
            lockedPackages(lockfile, headText),
            scanned.head,
            scanned.ignored,
          ),
          base:
            baseText === null
              ? null
              : unreadPackages(
                  lockedPackages(lockfile, baseText),
                  scanned.base,
                  scanned.ignored,
                ),
        },
      };
    });
  } catch (err) {
    // A scanner error can quote either copy of a lockfile or osv-scanner's
    // log, which name the packages already on the trunk.
    if (!redact) throw err;
    console.log(`::error title=OSV gate did not complete::${REDACTED_DETAIL}`);
    // Not process.exit: the finally must delete the lockfile copies.
    process.exitCode = 2;
    return;
  } finally {
    rmSync(baseDir, { recursive: true, force: true });
  }

  const licenses = await lookupLicenses([
    ...new Set(gated.flatMap((g) => g.result.addedPackages)),
  ]);

  let failed = false;
  for (const { lockfile, result, coverage } of gated) {
    const summary = renderSummary(result, licenses, lockfile, coverage, {
      redact,
    });
    console.log(summary);
    if (process.env.GITHUB_STEP_SUMMARY)
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
    for (const f of result.blocking)
      console.log(
        `::error file=${lockfile},title=Vulnerable dependency::${f.pkg}@${f.version} ${f.id} (${f.malware ? "malware" : f.severity})`,
      );
    for (const f of result.warnings)
      console.log(
        `::warning file=${lockfile},title=Unscored advisory::${f.pkg}@${f.version} ${f.id}`,
      );
    if (coverage.head.missing.length)
      console.log(
        `::error file=${lockfile},title=Packages osv-scanner did not read::${coverage.head.missing.length} of ${coverage.head.total} registry packages, starting with ${coverage.head.missing.slice(0, 5).join(", ")}`,
      );
    if (result.blocking.length || coverage.head.missing.length) failed = true;
  }
  if (failed) process.exit(1);
}

/** The file at a commit, or null when the commit does not have it. */
function gitFileAt(ref: string, path: string): string | null {
  const exists = spawnSync("git", ["cat-file", "-e", `${ref}:${path}`]);
  if (exists.status !== 0) return null;
  return git(["show", `${ref}:${path}`]);
}

if (import.meta.main) await main();
