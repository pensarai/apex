/**
 * Reads `osv-scanner scan source --format json` output and its log, and
 * derives each finding's severity, nearest fixed version and likely fix.
 * Shared by our own CI dependency gate and daily scan (scripts/osv-gate.ts)
 * and customer dependency scans, so it assumes nothing about the repository
 * scanned. It imports only Node built-ins: CI runs the gate without installing
 * packages.
 */
import { basename } from 'node:path';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unscored';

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
  /** Packages the run's `[[PackageOverrides]]` ignores left out (`ignoredPackagesFrom`). */
  ignoredPackages?: Set<string>;
  /** The `[[IgnoredVulns]]` ids that hid a finding in the run (`ignoredVulnsFrom`). */
  ignoredVulns?: Set<string>;
}

export interface OsvFinding {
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
  return comparePrerelease(x[4].split('.'), y[4].split('.'));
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

/** OpenSSF malicious-package advisories carry a `MAL-` id, as the id or as an alias of a GHSA. */
export function isMalwareAdvisory(ids: readonly string[]): boolean {
  return ids.some((i) => i.startsWith('MAL-'));
}

export function severityOf(maxSeverity: string | undefined): {
  severity: Severity;
  score: number | null;
} {
  const score = maxSeverity ? Number(maxSeverity) : NaN;
  if (!Number.isFinite(score)) return { severity: 'unscored', score: null };
  if (score >= 9) return { severity: 'critical', score };
  if (score >= 7) return { severity: 'high', score };
  if (score >= 4) return { severity: 'medium', score };
  return { severity: 'low', score };
}

function packagesOf(scan: OsvScan): OsvPackage[] {
  return (scan.results ?? []).flatMap((r) => r.packages ?? []);
}

export function findingsFromScan(scan: OsvScan): OsvFinding[] {
  const findings: OsvFinding[] = [];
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
              a.package.ecosystem === p.package.ecosystem)
        )
        .flatMap((a) => (a.ranges ?? []).flatMap((r) => r.events ?? []))
        .filter((e) => 'fixed' in e);
      findings.push({
        id,
        aliases: ids,
        pkg: p.package.name,
        version: p.package.version,
        ...severityOf(group.max_severity),
        malware: isMalwareAdvisory(ids),
        fixAvailable: fixEvents.length > 0,
        fixedIn: nearestFix(
          p.package.version,
          fixEvents.map((e) => e.fixed ?? '')
        ),
        summary: vuln?.summary ?? '',
      });
    }
  }
  return findings;
}

export function packageVersions(scan: OsvScan): Set<string> {
  return new Set(
    packagesOf(scan).map((p) => `${p.package.name}@${p.package.version}`)
  );
}

/**
 * The `[[IgnoredVulns]]` ids osv-scanner logs as hiding a finding ("<id> and
 * 1 alias have been filtered out because: …"), upper-cased. The scanner logs
 * the id as the entry spells it, even when it matched an alias.
 */
export function ignoredVulnsFrom(log: string | undefined): Set<string> {
  const ignored = new Set<string>();
  for (const line of (log ?? '').split('\n')) {
    const m =
      /^(\S+) (?:and \d+ alias(?:es)? )?(?:has|have) been filtered out because:/.exec(
        line.trim()
      );
    if (m) ignored.add(m[1].toUpperCase());
  }
  return ignored;
}

/**
 * The npm packages osv-scanner logs as dropped by a `[[PackageOverrides]]`
 * ignore ("Package npm/<name>/<version> has been filtered out because: …"),
 * as `name@version`. The scanner applies its own override rules (regex names,
 * groups, expiry), so callers take its word rather than repeating them. A
 * log line it does not recognize excuses nothing, so a coverage check fails
 * closed.
 */
export function ignoredPackagesFrom(log: string | undefined): Set<string> {
  const ignored = new Set<string>();
  for (const line of (log ?? '').split('\n')) {
    const m =
      /^Package npm\/(.+)\/([^/\s]+) has been filtered out because:/.exec(
        line.trim()
      );
    if (m) ignored.add(`${m[1]}@${m[2]}`);
  }
  return ignored;
}

/**
 * Splits a scan of several lockfiles into one scan per lockfile, in order.
 * osv-scanner names each result by the path it was given and leaves out a
 * lockfile with no packages, so a missing or unknown source throws
 * rather than reading as a lockfile with no findings. The exception is a
 * lockfile in `empty`, which the caller read and found to lock no registry
 * packages. osv-scanner reports Windows paths with forward slashes, so both
 * sides are compared that way.
 */
export function splitBySource(
  scan: OsvScan,
  lockfiles: string[],
  empty: ReadonlySet<string> = new Set()
): OsvScan[] {
  const slashed = (path = '') => path.replaceAll('\\', '/');
  const results = scan.results ?? [];
  for (const r of results)
    if (!lockfiles.some((l) => slashed(l) === slashed(r.source?.path)))
      throw new Error(
        `osv-scanner returned results for an unexpected source: ${r.source?.path}`
      );
  return lockfiles.map((path) => {
    const own = results.filter(
      (r) => slashed(r.source?.path) === slashed(path)
    );
    if (!own.length && !empty.has(path))
      throw new Error(`osv-scanner returned no results for ${path}`);
    return { results: own };
  });
}

/** What most likely clears a finding. */
export type LikelyFix =
  | 'remove'
  | 'upgrade'
  | 'override'
  | 'major-bump'
  | 'accept'
  | 'no-fix';

export function likelyFix(finding: OsvFinding, direct: boolean): LikelyFix {
  if (finding.malware) return 'remove';
  if (!finding.fixAvailable) return 'no-fix';
  // A fix exists, but not in a release above the locked version.
  if (!finding.fixedIn) return 'accept';
  const [major, minor] = finding.version.split('.').map(Number);
  const [fixMajor, fixMinor] = finding.fixedIn
    .replace(/^v/, '')
    .split('.')
    .map(Number);
  // Below 1.0.0 a minor is a breaking release.
  if (fixMajor !== major || (major === 0 && fixMinor !== minor))
    return 'major-bump';
  return direct ? 'upgrade' : 'override';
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
      if (c === '\\') {
        out.push(c, text[i + 1] ?? '');
        i++;
        continue;
      }
      if (c === '"') inString = false;
    } else if (c === '"') inString = true;
    else if (c === ',') {
      let j = i + 1;
      while (j < text.length && ' \t\r\n'.includes(text[j]!)) j++;
      if (text[j] === '}' || text[j] === ']') continue;
    }
    out.push(c);
  }
  return JSON.parse(out.join(''));
}

export const DEPENDENCY_FIELDS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
] as const;

/**
 * The installed copies, as `name@version`, of the packages a manifest in the
 * lockfile asks for by name: bun.lock's `workspaces`, or the root and workspace
 * entries (keys without `node_modules/`) of a package-lock.json. Anything else
 * is transitive, including another copy of a direct dependency nested under a
 * package that pins it, which upgrading the manifest leaves where it is.
 *
 * An npm v1 lockfile has no `packages` map and records no manifest: its
 * root's dependencies come from `rootManifest`, the package.json beside it,
 * resolved to the top-level `dependencies` entries. Without one, null.
 */
export function directDependencies(
  path: string,
  text: string,
  rootManifest?: Record<string, unknown>
): Set<string> | null {
  const isBun = basename(path) === 'bun.lock';
  const lock = (
    isBun ? parseJsonWithTrailingCommas(text) : JSON.parse(text)
  ) as Record<string, unknown>;
  if (!isBun && lock.packages === undefined) {
    if (!rootManifest) return null;
    const hoisted = (lock.dependencies ?? {}) as Record<
      string,
      { version?: unknown } | undefined
    >;
    const direct = new Set<string>();
    for (const field of DEPENDENCY_FIELDS) {
      const deps = rootManifest[field];
      if (!deps || typeof deps !== 'object') continue;
      for (const name of Object.keys(deps)) {
        const version = hoisted[name]?.version;
        if (typeof version === 'string') direct.add(`${name}@${version}`);
      }
    }
    return direct;
  }
  const packages = (lock.packages ?? {}) as Record<string, unknown>;
  const manifests: [string, Record<string, unknown>][] = (
    isBun
      ? Object.entries((lock.workspaces ?? {}) as Record<string, unknown>)
      : Object.entries(packages).filter(
          ([key]) => !key.includes('node_modules/')
        )
  ).flatMap(([key, m]) =>
    m && typeof m === 'object' ? [[key, m as Record<string, unknown>]] : []
  );
  // A workspace's own copy of a dependency if it has one, else the hoisted copy.
  const installed = (
    workspace: string,
    manifest: Record<string, unknown>,
    name: string
  ): string | undefined => {
    if (isBun) {
      const own =
        workspace && typeof manifest.name === 'string'
          ? packages[`${manifest.name}/${name}`]
          : undefined;
      const entry = own ?? packages[name];
      const id: unknown = Array.isArray(entry) ? entry[0] : undefined;
      return typeof id === 'string' ? id : undefined;
    }
    const entry = ((workspace
      ? packages[`${workspace}/node_modules/${name}`]
      : undefined) ?? packages[`node_modules/${name}`]) as
      | { name?: unknown; version?: unknown }
      | undefined;
    if (typeof entry?.version !== 'string') return undefined;
    return `${typeof entry.name === 'string' ? entry.name : name}@${entry.version}`;
  };
  const direct = new Set<string>();
  for (const [workspace, manifest] of manifests)
    for (const field of DEPENDENCY_FIELDS) {
      const deps = manifest[field];
      if (!deps || typeof deps !== 'object') continue;
      for (const name of Object.keys(deps)) {
        const copy = installed(workspace, manifest, name);
        if (copy) direct.add(copy);
      }
    }
  return direct;
}
