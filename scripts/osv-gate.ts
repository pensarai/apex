#!/usr/bin/env bun
/**
 * Fails a PR that introduces a dependency with a critical or high advisory, or
 * any malware advisory, in any gated lockfile (`GATED_LOCKFILES` or a tracked
 * requirements*.txt), or whose lockfile holds a registry package osv-scanner did not read.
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
import { spawnSync } from 'node:child_process';
import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import {
  compareVersions,
  directDependencies,
  findingsFromScan,
  ignoredPackagesFrom,
  ignoredVulnsFrom,
  likelyFix,
  packageVersions,
  parseJsonWithTrailingCommas,
  splitBySource,
  type LikelyFix,
  type OsvFinding,
  type OsvScan,
  type Severity,
} from './osv';

export interface GateResult {
  blocking: OsvFinding[];
  warnings: OsvFinding[];
  introduced: OsvFinding[];
  existing: OsvFinding[];
  addedPackages: string[];
}

const isBlocking = (f: OsvFinding) =>
  f.malware || f.severity === 'critical' || f.severity === 'high';

export function compareScans(
  base: OsvScan,
  head: OsvScan,
  compare = compareVersions
): GateResult {
  // Two findings are the same advisory on the same package when any id or
  // alias matches: osv-scanner's group ids are only sorted, so the first id can
  // change between scans when the duplicate records that apply change.
  const same = (a: OsvFinding, b: OsvFinding) =>
    a.pkg === b.pkg && a.aliases.some((x) => b.aliases.includes(x));
  const baseFindings = findingsFromScan(base);
  const headFindings = findingsFromScan(head);
  const existing: OsvFinding[] = [];
  const introduced: OsvFinding[] = [];
  for (const h of headFindings) {
    const baseVersions = new Set(
      baseFindings.filter((b) => same(b, h)).map((b) => b.version)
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
    const byVersion = (a: string, b: string) => compare(a, b) ?? 0;
    const headVersions = new Set(
      headFindings.filter((x) => same(x, h)).map((x) => x.version)
    );
    const removed = [...baseVersions]
      .filter((v) => !headVersions.has(v))
      .sort(byVersion);
    const added = [...headVersions]
      .filter((v) => !baseVersions.has(v))
      .sort(byVersion);
    const upgrades = new Set<string>();
    for (const a of added) {
      const i = removed.findIndex((r) => (compare(a, r) ?? 0) > 0);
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
      (f) => !isBlocking(f) && f.severity === 'unscored'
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
      if (quote === '"' && c === '\\') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '#') return line.slice(0, i);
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
    return m[1] ?? '';
  }
  if (raw === 'true') return true;
  if (raw === 'false') return false;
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
  toml.split('\n').forEach((raw, n) => {
    const line = stripComment(raw).trim();
    if (!line) return;
    const where = `osv-scanner.toml line ${n + 1}`;
    const header = /^\[\[\s*([A-Za-z]+)\s*\]\]$/.exec(line);
    if (header) {
      const name = header[1] ?? '';
      const table = (Object.keys(config) as (keyof OsvConfig)[]).find(
        (t) => t.toLowerCase() === name.toLowerCase()
      );
      if (!table)
        throw new Error(`${where}: the gate does not check [[${name}]] tables`);
      current = {};
      config[table].push(current);
      return;
    }
    if (line.startsWith('['))
      throw new Error(
        `${where}: the gate cannot check "${line}"; use [[IgnoredVulns]] or [[PackageOverrides]] with one-line keys`
      );
    const kv = /^([A-Za-z][\w.-]*)\s*=\s*(.+)$/.exec(line);
    if (!kv) throw new Error(`${where}: cannot read "${line}"`);
    const key = kv[1] ?? '';
    const value = kv[2] ?? '';
    if (value.startsWith('"""') || value.startsWith("'''"))
      throw new Error(`${where}: the gate cannot check multi-line strings`);
    // A top-level key can hold the same exceptions as an array of inline
    // tables (IgnoredVulns = [{ ... }]), so none is allowed.
    if (!current)
      throw new Error(
        `${where}: the gate allows no top-level settings; put exceptions in [[IgnoredVulns]] or [[PackageOverrides]] tables`
      );
    // An inline table can spell an ignore many ways ({ "ignore" = true }, ...);
    // dotted keys can only spell it one way, which the gate checks exactly.
    if (value.startsWith('{'))
      throw new Error(
        `${where}: write dotted keys (vulnerability.ignore = true), not inline tables`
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
  return override.ignore === true || override['vulnerability.ignore'] === true;
}

const hasReason = (entry: ConfigEntry) =>
  typeof entry.reason === 'string' && entry.reason.trim() !== '';

/**
 * Every way osv-scanner.toml can hide a finding needs a reason: an ignored
 * advisory must also name it, and a package override that ignores the package
 * or its vulnerabilities is held to the same rule.
 */
export function invalidExceptions(config: OsvConfig): string[] {
  const ignored = config.IgnoredVulns.flatMap((e, i) => {
    const problems: string[] = [];
    if (typeof e.id !== 'string' || !e.id)
      problems.push(`entry ${i + 1} has no id`);
    if (!hasReason(e))
      problems.push(
        `${typeof e.id === 'string' ? e.id : `entry ${i + 1}`} has no reason`
      );
    return problems;
  });
  const overrides = config.PackageOverrides.flatMap((o, i) =>
    overrideHides(o) && !hasReason(o)
      ? [
          `${typeof o.name === 'string' ? o.name : `override ${i + 1}`} ignores vulnerabilities without a reason`,
        ]
      : []
  );
  return [...ignored, ...overrides];
}

// The categories and date rules of .grype.yaml (scripts/check-grype-config.ts),
// so one exception format serves both scans. Keep the two in step.
export const EXCEPTION_CATEGORIES = [
  'offensive-tool',
  'build-tool',
  'false-positive',
  'no-upstream-fix',
  'no-fix',
  'release-age-wait',
] as const;
const WHOLE_PACKAGE_CATEGORIES = new Set(['offensive-tool', 'build-tool']);
const CATEGORY_REASON = new RegExp(`^(${EXCEPTION_CATEGORIES.join('|')}): \\S`);
const FIXED_IN = /\bfixed in \S+ (?:\d+:)?v?\d+(?:\.\d+)+/i;
const ARRIVES_WITH = /\barrives with \S/i;
const CLEARS_ON = /\bclears the wait on (\d{4}-\d{2}-\d{2})\b/i;
const REVISIT_BY = /\brevisit by (\d{4}-\d{2}-\d{2})\b/i;
const REVISIT_CATEGORIES = new Set(['no-upstream-fix', 'no-fix']);

const isDate = (value: string) => {
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value);
};

function reasonProblems(
  at: string,
  reason: unknown,
  wholePackage: boolean,
  today: string
): string[] {
  if (typeof reason !== 'string' || !CATEGORY_REASON.test(reason))
    return [
      `${at}: the reason must start with one of ${EXCEPTION_CATEGORIES.map((c) => `\`${c}:\``).join(', ')} and say why`,
    ];
  const category = reason.slice(0, reason.indexOf(':'));
  const problems: string[] = [];
  if (wholePackage && !WHOLE_PACKAGE_CATEGORIES.has(category))
    problems.push(
      `${at} hides every advisory on a package, which only \`offensive-tool\` and \`build-tool\` may do; accept each advisory in an [[IgnoredVulns]] entry`
    );
  if (
    category === 'no-upstream-fix' &&
    !(FIXED_IN.test(reason) && ARRIVES_WITH.test(reason))
  )
    problems.push(
      `${at}: the reason must name the fixed version ("fixed in <package> <version>") and the release that brings it ("arrives with <release>")`
    );
  if (REVISIT_CATEGORIES.has(category)) {
    const revisit = REVISIT_BY.exec(reason)?.[1];
    if (!revisit || !isDate(revisit))
      problems.push(
        `${at}: the reason must say when to check again for a fix ("revisit by YYYY-MM-DD")`
      );
    else if (revisit < today)
      problems.push(
        `${at} was due for a revisit on ${revisit}; check for a fix, then upgrade and remove the entry or set a new revisit date`
      );
  }
  if (category === 'release-age-wait') {
    const clears = CLEARS_ON.exec(reason)?.[1];
    if (!FIXED_IN.test(reason) || !clears || !isDate(clears))
      problems.push(
        `${at}: the reason must name the fixed version ("fixed in <package> <version>") and the date it clears the release-age wait ("clears the wait on YYYY-MM-DD")`
      );
    else if (clears < today)
      problems.push(
        `${at} waited for a release that cleared the wait on ${clears}; land the upgrade and remove the entry`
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
  today = new Date().toISOString().slice(0, 10)
): string[] {
  const ignored = config.IgnoredVulns.flatMap((e, i) =>
    reasonProblems(
      typeof e.id === 'string' && e.id ? e.id : `[[IgnoredVulns]] ${i + 1}`,
      e.reason,
      false,
      today
    )
  );
  const overrides = config.PackageOverrides.flatMap((o, i) =>
    overrideHides(o)
      ? reasonProblems(
          `[[PackageOverrides]] ${typeof o.name === 'string' ? o.name : i + 1}`,
          o.reason,
          true,
          today
        )
      : []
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
  today = new Date().toISOString().slice(0, 10)
): string[] {
  const invalid = new Set(invalidExceptions(config));
  return exceptionFormatProblems(config, today)
    .filter((p) => !invalid.has(p))
    .map((p) => `\`osv-scanner.toml\` exception ${p}`);
}

const SEVERITY_ORDER: Severity[] = [
  'critical',
  'high',
  'unscored',
  'medium',
  'low',
];

/** Registry and advisory text is external: keep it inside one table cell. */
function tableCell(text: string): string {
  return text.replace(/\s*[\r\n]+\s*/g, ' ').replace(/\|/g, '\\|');
}

function findingRows(findings: OsvFinding[]): string[] {
  return [...findings]
    .sort(
      (a, b) =>
        SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
    )
    .map(
      (f) =>
        `| ${f.malware ? 'malware' : f.severity}${f.score === null ? '' : ` (${f.score})`} | \`${f.pkg}@${f.version}\` | ${f.id} | ${f.fixAvailable ? 'yes' : 'no'} | ${tableCell(f.summary)} |`
    );
}

function counts(findings: OsvFinding[]): string {
  const by = new Map<string, Set<string>>();
  for (const f of findings) {
    const key = f.malware ? 'malware' : f.severity;
    by.set(key, (by.get(key) ?? new Set()).add(`${f.pkg}\0${f.id}`));
  }
  const parts = ['malware', ...SEVERITY_ORDER]
    .filter((s) => by.has(s))
    .map((s) => `${by.get(s)!.size} ${s}`);
  return parts.length ? parts.join(', ') : 'none';
}

const MAX_LISTED = 20;

function packageList(packages: string[]): string {
  const listed = packages.slice(0, MAX_LISTED).map((p) => `\`${p}\``);
  if (packages.length > MAX_LISTED)
    listed.push(`and ${packages.length - MAX_LISTED} more`);
  return listed.join(', ');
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
      `**Blocked:** osv-scanner did not read ${head.missing.length} of the ${head.total} registry packages locked in \`${lockfile}\`, so they were never checked for advisories: ${packageList(head.missing)}. Check that the lockfile is one the package manager wrote, and the osv-scanner version.`
    );
  } else {
    const hidden = head.hidden.length
      ? `, apart from ${head.hidden.length} that \`[[PackageOverrides]]\` entries hide with \`ignore = true\``
      : '';
    lines.push(
      `osv-scanner read all ${head.total} registry packages locked in \`${lockfile}\`${hidden}.`
    );
  }
  if (head.other)
    lines.push(
      `${head.other} workspace, link, file or Git entries are not counted.`
    );
  if (base === null)
    lines.push(
      `\`${lockfile}\` is new in this PR, so every advisory in it counts as introduced.`
    );
  else if (base.missing.length)
    lines.push(
      `**Warning:** osv-scanner did not read ${base.missing.length} of the ${base.total} registry packages in the merge base's \`${lockfile}\`: ${packageList(base.missing)}. Advisories already on them may show as introduced by this PR.`
    );
  return [lines.join(' '), ''];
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
  { redact = false }: { redact?: boolean } = {}
): string {
  const header =
    '| Severity | Package | Advisory | Fix | Summary |\n| --- | --- | --- | --- | --- |';
  const lines = [
    `## Vulnerable dependencies in \`${lockfile}\``,
    '',
    ...coverageLines(coverage, lockfile),
  ];
  if (result.blocking.length) {
    lines.push(
      `**Blocked:** this PR introduces ${result.blocking.length} critical, high or malware advisories in \`${lockfile}\`. Upgrade or remove the package, or add an \`[[IgnoredVulns]]\` entry with a \`reason\` to \`osv-scanner.toml\`.`,
      '',
      header,
      ...findingRows(result.blocking),
      ''
    );
  } else {
    lines.push(
      `No critical, high or malware advisories introduced in \`${lockfile}\`.`,
      ''
    );
  }
  const other = result.introduced.filter((f) => !result.blocking.includes(f));
  if (other.length) {
    lines.push(
      '### Other introduced advisories',
      '',
      header,
      ...findingRows(other),
      ''
    );
  }
  lines.push(
    '### Already in the lockfile',
    '',
    `Not blocking: ${counts(result.existing)}.`,
    ''
  );
  const existingSevere = result.existing.filter(isBlocking);
  if (existingSevere.length && redact) lines.push(REDACTED_DETAIL, '');
  else if (existingSevere.length) {
    lines.push(
      '<details><summary>Critical and high</summary>',
      '',
      header,
      ...findingRows(existingSevere),
      '',
      '</details>',
      ''
    );
  }
  if (result.addedPackages.length) {
    lines.push(
      `### Added packages (${result.addedPackages.length})`,
      '',
      '| Package | License |',
      '| --- | --- |',
      ...result.addedPackages.map(
        (p) => `| \`${p}\` | ${tableCell(licenses.get(p) ?? 'not looked up')} |`
      ),
      ''
    );
  }
  return lines.join('\n');
}

const MAX_LICENSE_LOOKUPS = 200;

export async function lookupLicenses(
  packages: string[],
  fetcher: typeof fetch = fetch,
  timeoutMs = 10_000
): Promise<Map<string, string>> {
  const licenses = new Map<string, string>();
  const queue = packages.slice(0, MAX_LICENSE_LOOKUPS);
  const worker = async () => {
    for (let p = queue.shift(); p !== undefined; p = queue.shift()) {
      const at = p.lastIndexOf('@');
      const name = p.slice(0, at);
      const version = p.slice(at + 1);
      const url = `https://registry.npmjs.org/${name.replace('/', '%2f')}/${encodeURIComponent(version)}`;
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
          typeof meta.license === 'string' ? meta.license : meta.license?.type;
        licenses.set(p, license || 'none declared');
      } catch {
        // Report-only: a registry failure leaves the license unknown and the gate unchanged.
        licenses.set(p, 'unknown (registry unreachable)');
      }
    }
  };
  await Promise.all(Array.from({ length: 8 }, worker));
  return licenses;
}

/** Fixed lockfile paths, in addition to the discovered requirements files. */
export const GATED_LOCKFILES = [
  'bun.lock',
  // Installed with `npm ci` into the offsec Camoufox sandbox images.
  'src/core/tools/offsec-sandbox/package-lock.json',
];

const isPipRequirements = (path: string) =>
  /^requirements.*\.txt$/.test(basename(path));

function gatedLockfiles(): string[] {
  const requirements = git([
    'ls-files',
    '-z',
    '--',
    ':(glob)**/requirements*.txt',
  ])
    .split('\0')
    .filter(Boolean);
  return [...new Set([...GATED_LOCKFILES, ...requirements])];
}

/** Paths a gated lockfile had before it moved, so a merge base from before the move still has a baseline. */
export const PREVIOUS_LOCKFILE_PATHS: Record<string, readonly string[]> = {
  'src/core/tools/offsec-sandbox/package-lock.json': [
    'src/core/agents/offSecAgent/tools/offsec-sandbox/package-lock.json',
  ],
};

/** A gated lockfile at the merge base: under its current path, else under a path it had before. */
export function baseLockfileText(
  lockfile: string,
  fileAt: (path: string) => string | null
): string | null {
  for (const path of [lockfile, ...(PREVIOUS_LOCKFILE_PATHS[lockfile] ?? [])]) {
    const text = fileAt(path);
    if (text !== null) return text;
  }
  return null;
}

function git(args: string[]): string {
  const res = spawnSync('git', args, {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  if (res.status !== 0)
    throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
  return res.stdout;
}

/**
 * `download` refreshes the local advisory database. Only the first scan does it,
 * so every scan in one run compares against the same snapshot.
 */
function scan(
  lockfiles: string[],
  { config, download = false }: { config?: string; download?: boolean } = {}
): OsvScan {
  const args = [
    'scan',
    'source',
    // Full offline mode: only the advisory database download touches the
    // network; no other scanner feature can send the dependency list anywhere.
    '--offline',
    ...(download ? ['--download-offline-databases'] : []),
    '--all-packages',
    '--format',
    'json',
    ...lockfiles.flatMap((l) => ['-L', l]),
    ...(config ? ['--config', config] : []),
  ];
  const res = spawnSync('osv-scanner', args, {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  if (res.error)
    throw new Error(`osv-scanner could not run: ${res.error.message}`);
  // 0: nothing found, 1: vulnerabilities found. Anything else is a failed scan.
  if (res.status !== 0 && res.status !== 1)
    throw new Error(
      `osv-scanner failed on ${lockfiles.join(', ')} (exit ${res.status}): ${res.stderr}`
    );
  const scanned = JSON.parse(res.stdout) as OsvScan;
  scanned.ignoredPackages = ignoredPackagesFrom(res.stderr);
  scanned.ignoredVulns = ignoredVulnsFrom(res.stderr);
  return scanned;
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
  fullyRead: boolean
): string[] {
  if (!fullyRead) return [];
  return config.IgnoredVulns.flatMap((e) =>
    typeof e.id === 'string' && !ignored.has(e.id.toUpperCase()) ? [e.id] : []
  );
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

function comparePipVersions(a: string, b: string): number | null {
  const release = /^\d+(?:\.\d+)*$/;
  const leftRelease = a.replace(/^v/i, '');
  const rightRelease = b.replace(/^v/i, '');
  if (!release.test(leftRelease) || !release.test(rightRelease)) return null;
  const x = leftRelease.split('.');
  const y = rightRelease.split('.');
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const left = BigInt(x[i] ?? '0');
    const right = BigInt(y[i] ?? '0');
    if (left !== right) return left > right ? 1 : -1;
  }
  return 0;
}

/**
 * Scans every gated lockfile and its base copy together, then compares each
 * pair. A lockfile the PR adds is compared against an empty scan, so every
 * advisory in it is introduced.
 */
export function scanAndCompare(
  pairs: LockfilePair[],
  config: string,
  scanner: typeof scan = scan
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
      : [{ path: p.head, text: p.headText }]
  );
  const lockfiles = copies.map((c) => c.path);
  // osv-scanner leaves out a lockfile with no registry packages, and exits
  // 128 when none it was given holds one.
  const empty = new Set(
    copies
      .filter((c) => lockedPackages(c.path, c.text).registry.size === 0)
      .map((c) => c.path)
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
    const compare = isPipRequirements(p.head)
      ? comparePipVersions
      : compareVersions;
    return { base, head, result: compareScans(base, head, compare), ignored };
  });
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

function pinnedRequirements(path: string, text: string): LockedPackages {
  const registry = new Set<string>();
  const lines = text
    .replace(/^[^\S\r\n]*#.*$/gm, '')
    .replace(/\\\r?\n/g, '')
    .split(/\r?\n/);
  for (const [i, raw] of lines.entries()) {
    const line = raw.replace(/(?:^|\s)#.*$/, '').trim();
    if (!line || line === '--require-hashes') continue;
    const requirement = line.replace(/\s+--hash(?:=|\s+)\S+/g, '').trim();
    const pin =
      /^([\w.-]+)(?:\[[\w., -]+\])?\s*==\s*([\w.!+-]+)(?:\s*;\s*.+)?$/.exec(
        requirement
      );
    if (!pin)
      throw new Error(
        `${path}: requirement ${i + 1} must be an exact registry pin`
      );
    const [, name, version] = pin;
    registry.add(`${normalizePipName(name)}@${version}`);
  }
  return { registry, other: 0 };
}

const normalizePipName = (name: string) =>
  name.toLowerCase().replace(/[-_.]+/g, '-');

const normalizePipPackage = (pkg: string) => {
  const at = pkg.lastIndexOf('@');
  return `${normalizePipName(pkg.slice(0, at))}${pkg.slice(at)}`;
};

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
  if (isPipRequirements(path)) return pinnedRequirements(path, text);
  const isBun = basename(path) === 'bun.lock';
  if (!isBun && basename(path) !== 'package-lock.json')
    throw new Error(
      `${path}: the gate reads bun.lock, package-lock.json and requirements*.txt only`
    );
  const lock = (
    isBun ? parseJsonWithTrailingCommas(text) : JSON.parse(text)
  ) as {
    packages?: unknown;
  } | null;
  const packages = lock?.packages;
  if (!packages || typeof packages !== 'object' || Array.isArray(packages))
    throw new Error(`${path} has no packages map the gate can read`);
  const registry = new Set<string>();
  let other = 0;
  for (const [key, entry] of Object.entries(
    packages as Record<string, unknown>
  )) {
    if (isBun) {
      const id: unknown = Array.isArray(entry) ? entry[0] : undefined;
      const at = typeof id === 'string' ? id.indexOf('@', 1) : -1;
      if (typeof id !== 'string' || at < 1)
        throw new Error(`${path}: cannot read the package entry "${key}"`);
      const version = id.slice(at + 1);
      if (REGISTRY_VERSION.test(version)) registry.add(id);
      else if (BUN_NOT_REGISTRY.test(version)) other++;
      else
        throw new Error(`${path}: cannot read the version of "${key}" (${id})`);
      continue;
    }
    if (key === '') continue;
    if (!entry || typeof entry !== 'object')
      throw new Error(`${path}: cannot read the package entry "${key}"`);
    const e = entry as {
      name?: unknown;
      version?: unknown;
      resolved?: unknown;
      link?: unknown;
    };
    const at = key.lastIndexOf('node_modules/');
    if (
      e.link === true ||
      at === -1 ||
      (typeof e.resolved === 'string' && NPM_NOT_REGISTRY.test(e.resolved))
    ) {
      other++;
      continue;
    }
    const name =
      typeof e.name === 'string'
        ? e.name
        : key.slice(at + 'node_modules/'.length);
    if (typeof e.version !== 'string' || !REGISTRY_VERSION.test(e.version))
      throw new Error(
        `${path}: cannot read the version of "${key}" (${String(e.version)})`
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
  path = ''
): Coverage {
  const read = packageVersions(scan);
  const pip = isPipRequirements(path);
  const readIds = pip ? new Set([...read].map(normalizePipPackage)) : read;
  const ignoredIds = pip
    ? new Set([...ignored].map(normalizePipPackage))
    : ignored;
  const missing: string[] = [];
  const hidden: string[] = [];
  for (const p of [...locked.registry].sort()) {
    if (readIds.has(p)) continue;
    (ignoredIds.has(p) ? hidden : missing).push(p);
  }
  return { total: locked.registry.size, other: locked.other, missing, hidden };
}

/** One unaccepted critical, high or malware advisory the full scan found. */
export interface FullScanFinding {
  lockfile: string;
  package: string;
  version: string;
  advisory: string;
  aliases: string[];
  severity: Severity | 'malware';
  score: number | null;
  fixedIn: string | null;
  direct: boolean;
  fix: LikelyFix;
  summary: string;
}

/** What `--full --out` writes for scripts/security-findings.ts. */
export interface FullScanReport {
  scanner: 'osv';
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
  direct: Set<string>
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
        severity: f.malware ? 'malware' : f.severity,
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
    '## Full OSV scan',
    '',
    `Gated lockfiles and requirements: ${report.lockfiles.map((l) => `\`${l}\``).join(', ')}.`,
    '',
  ];
  for (const p of report.problems) lines.push(`**Not checked:** ${p}`, '');
  if (!report.findings.length)
    lines.push('No unaccepted critical, high or malware advisories.', '');
  else
    lines.push(
      `**${report.findings.length} unaccepted critical, high or malware advisories.** Fix each (upgrade, \`overrides\` pin or major bump), or accept it in \`osv-scanner.toml\` with its category (docs/agents/dependencies.md).`,
      '',
      '| Severity | Lockfile | Package | Advisory | Fixed in | Likely fix |',
      '| --- | --- | --- | --- | --- | --- |',
      ...report.findings.map(
        (f) =>
          `| ${f.severity}${f.score === null ? '' : ` (${f.score})`} | \`${f.lockfile}\` | \`${f.package}@${f.version}\` | ${f.advisory} | ${f.fixedIn ?? 'none'} | ${f.fix} |`
      ),
      ''
    );
  if (report.staleExceptions.length)
    lines.push(`${STALE_NOTE}: ${report.staleExceptions.join(', ')}.`, '');
  return lines.join('\n');
}

const STALE_NOTE =
  'Stale `osv-scanner.toml` entries, which hid no finding in this scan and can be removed (information only)';

export const REDACTED_DETAIL =
  "This repository's Actions output is public, so the details are left out. Run `bun scripts/security-findings.ts --local` (docs/agents/dependencies.md) to see them.";

/**
 * The summary for a public repo's Actions output: counts only, never an
 * advisory, package or path. The detail comes from running the scan locally.
 */
export function renderRedactedFullSummary(report: FullScanReport): string {
  const failed = report.findings.length || report.problems.length;
  return [
    `## Full OSV scan: ${failed ? 'fail' : 'pass'}`,
    '',
    `${report.findings.length} unaccepted critical, high or malware advisories; ${report.problems.length} lockfiles not fully read or exceptions past their date or format.`,
    '',
    ...(report.staleExceptions.length
      ? [
          `${report.staleExceptions.length} stale \`osv-scanner.toml\` entries hid no finding in this scan and can be removed (information only).`,
          '',
        ]
      : []),
    ...(failed || report.staleExceptions.length ? [REDACTED_DETAIL, ''] : []),
  ].join('\n');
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
        `::error title=OSV scan failed::${report.findings.length} unaccepted advisories, ${report.problems.length} lockfiles not fully read or exceptions past their date or format. ${REDACTED_DETAIL}`
      );
  } else {
    for (const f of report.findings)
      console.log(
        `::error file=${f.lockfile},title=Vulnerable dependency::${f.package}@${f.version} ${f.advisory} (${f.severity})`
      );
    for (const p of report.problems)
      console.log(`::error title=Not checked::${p}`);
  }
  if (failed) process.exit(1);
}

function fullScanReport(): FullScanReport {
  const root = git(['rev-parse', '--show-toplevel']).trim();
  process.chdir(root);
  const config = resolve('osv-scanner.toml');
  const osvConfig = parseOsvConfig(readFileSync(config, 'utf8'));
  const problems = invalidExceptions(osvConfig);
  if (problems.length)
    throw new Error(`osv-scanner.toml: ${problems.join('; ')}`);
  const lockfiles = gatedLockfiles();
  const texts = lockfiles.map((l) => readFileSync(l, 'utf8'));
  const paths = lockfiles.map((l) => resolve(l));
  const empty = new Set(
    paths.filter(
      (_, i) => lockedPackages(lockfiles[i]!, texts[i]!).registry.size === 0
    )
  );
  const toScan = paths.filter((p) => !empty.has(p));
  // osv-scanner exits 128 when no lockfile it was given holds a package.
  const scanned: OsvScan = toScan.length
    ? scan(toScan, { config, download: true })
    : { results: [] };
  const scans = splitBySource(scanned, paths, empty);
  const report: FullScanReport = {
    scanner: 'osv',
    lockfiles,
    findings: [],
    problems: fullScanExceptionProblems(osvConfig),
    staleExceptions: [],
  };
  let fullyRead = true;
  lockfiles.forEach((lockfile, i) => {
    const text = texts[i]!;
    const coverage = unreadPackages(
      lockedPackages(lockfile, text),
      scans[i]!,
      scanned.ignoredPackages ?? new Set(),
      lockfile
    );
    if (coverage.missing.length) {
      fullyRead = false;
      report.problems.push(
        `osv-scanner did not read ${coverage.missing.length} of the ${coverage.total} registry packages locked in \`${lockfile}\`: ${packageList(coverage.missing)}.`
      );
    }
    report.findings.push(
      ...fullScanFindings(
        scans[i]!,
        lockfile,
        isPipRequirements(lockfile)
          ? packageVersions(scans[i]!)
          : (directDependencies(lockfile, text) ?? new Set())
      )
    );
  });
  report.staleExceptions = staleExceptions(
    osvConfig,
    scanned.ignoredVulns ?? new Set(),
    fullyRead
  );
  return report;
}

/** The trunk as the remote names it (`origin/staging` today), never hardcoded. */
function defaultBranchRef(): string {
  const res = spawnSync(
    'git',
    ['symbolic-ref', '--short', 'refs/remotes/origin/HEAD'],
    { encoding: 'utf8' }
  );
  if (res.status !== 0)
    throw new Error(
      'Cannot tell the default branch: origin/HEAD is not set. Run `git remote set-head origin --auto`, or pass --base <ref>.'
    );
  return res.stdout.trim();
}

/** `--check-config`, run by `bun run lint`: the exception format, without a scan. */
function checkConfig(): void {
  const root = git(['rev-parse', '--show-toplevel']).trim();
  let problems: string[];
  try {
    problems = exceptionFormatProblems(
      parseOsvConfig(readFileSync(join(root, 'osv-scanner.toml'), 'utf8'))
    );
  } catch (err) {
    problems = [err instanceof Error ? err.message : String(err)];
  }
  if (!problems.length) {
    console.log(
      'osv-gate --check-config: OK — every exception has a categorized reason.'
    );
    return;
  }
  for (const p of problems) console.log(`::error file=osv-scanner.toml::${p}.`);
  console.error(
    `osv-gate --check-config: ${problems.length} problems. See docs/agents/dependencies.md.`
  );
  process.exit(1);
}

async function main(): Promise<void> {
  if (process.argv.includes('--check-config')) return checkConfig();
  if (process.argv.includes('--full')) {
    const outArg = process.argv.indexOf('--out');
    return fullScan({
      out: outArg === -1 ? undefined : process.argv[outArg + 1],
      json: process.argv.includes('--json'),
      redact: process.argv.includes('--redact'),
    });
  }
  const redact = process.argv.includes('--redact');
  const baseArg = process.argv.indexOf('--base');
  const baseRef =
    baseArg === -1 ? defaultBranchRef() : process.argv[baseArg + 1];
  if (!baseRef) throw new Error('--base needs a ref');
  const root = git(['rev-parse', '--show-toplevel']).trim();
  process.chdir(root);

  const config = resolve('osv-scanner.toml');
  let problems: string[];
  try {
    problems = invalidExceptions(parseOsvConfig(readFileSync(config, 'utf8')));
  } catch (err) {
    // A config the gate cannot read is a failed gate, reported where it points.
    console.log(
      `::error file=osv-scanner.toml::${err instanceof Error ? err.message : String(err)}`
    );
    process.exit(1);
  }
  if (problems.length) {
    for (const p of problems)
      console.log(`::error file=osv-scanner.toml::Exception ${p}`);
    process.exit(1);
  }

  const mergeBase = git(['merge-base', baseRef, 'HEAD']).trim();
  const baseDir = mkdtempSync(join(tmpdir(), 'osv-gate-base-'));
  let gated: {
    lockfile: string;
    result: GateResult;
    coverage: LockfileCoverage;
  }[];
  try {
    const pairs = gatedLockfiles().map((lockfile, i) => {
      const headText = readFileSync(lockfile, 'utf8');
      const baseText = baseLockfileText(lockfile, (path) =>
        gitFileAt(mergeBase, path)
      );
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
            lockfile
          ),
          base:
            baseText === null
              ? null
              : unreadPackages(
                  lockedPackages(lockfile, baseText),
                  scanned.base,
                  scanned.ignored,
                  lockfile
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
    ...new Set(
      gated
        .filter((g) => !isPipRequirements(g.lockfile))
        .flatMap((g) => g.result.addedPackages)
    ),
  ]);

  let failed = false;
  for (const { lockfile, result, coverage } of gated) {
    const summary = renderSummary(
      result,
      isPipRequirements(lockfile) ? new Map() : licenses,
      lockfile,
      coverage,
      { redact }
    );
    console.log(summary);
    if (process.env.GITHUB_STEP_SUMMARY)
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`);
    for (const f of result.blocking)
      console.log(
        `::error file=${lockfile},title=Vulnerable dependency::${f.pkg}@${f.version} ${f.id} (${f.malware ? 'malware' : f.severity})`
      );
    for (const f of result.warnings)
      console.log(
        `::warning file=${lockfile},title=Unscored advisory::${f.pkg}@${f.version} ${f.id}`
      );
    if (coverage.head.missing.length)
      console.log(
        `::error file=${lockfile},title=Packages osv-scanner did not read::${coverage.head.missing.length} of ${coverage.head.total} registry packages, starting with ${coverage.head.missing.slice(0, 5).join(', ')}`
      );
    if (result.blocking.length || coverage.head.missing.length) failed = true;
  }
  if (failed) process.exit(1);
}

/** The file at a commit, or null when the commit does not have it. */
function gitFileAt(ref: string, path: string): string | null {
  const exists = spawnSync('git', ['cat-file', '-e', `${ref}:${path}`]);
  if (exists.status !== 0) return null;
  return git(['show', `${ref}:${path}`]);
}

if (import.meta.main) await main();
