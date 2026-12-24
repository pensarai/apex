#!/usr/bin/env bun
/**
 * Reports the security scans (.github/workflows/security-scan.yml and
 * image-scan.yml) in the run that ran them. Nothing is posted anywhere: the
 * run is the record. It fails when a finding no exception accepts, or a scan
 * that did not complete, is reported.
 *
 *   bun scripts/security-findings.ts --source daily|deploy --dir <artifacts> --out <file>
 *   bun scripts/security-findings.ts --source daily|deploy --redact
 *   GH_TOKEN=$(gh auth token) bun scripts/security-findings.ts --local [--out <file>]
 *
 * The first, in security-report.yml, writes the machine-readable report
 * (`SecurityFindings`) to `<file>`, which the workflow keeps as the
 * `security-findings` artifact, and a readable job summary. `--redact`, for a
 * public repo whose Actions output anyone can read, reads no artifacts and
 * reports only which scans passed. `--local` runs the OSV and zizmor scans in
 * this checkout and prints the same report as JSON: how an automation gets the
 * detail a redacted run leaves out. It needs `osv-scanner` and `zizmor` on
 * PATH, and a token for zizmor's online audits.
 *
 * `<artifacts>` holds the run's downloaded artifacts:
 * `security-scan-osv-attempt-<n>/` (osv-gate.ts --full --out),
 * `security-scan-zizmor-attempt-<n>/` (zizmor JSON) and one `image-scan-*`
 * directory per scanned image (image-scan.ts verdict). Each scan job's latest
 * attempt and conclusion come from the run's jobs API; SCAN_RESULT and
 * IMAGES_RESULT (empty when the source does not scan images) cover a scan
 * whose jobs never started, and IMAGES_PROBLEM says why the images were not
 * scanned. A scan that did not succeed without leaving findings is reported
 * as a scanner problem, so a broken scan is never read as a clean one.
 * Rules: docs/agents/dependencies.md.
 */
import { spawnSync } from "node:child_process";
import {
  appendFileSync,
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
import { REDACTED_DETAIL, type FullScanReport } from "./osv-gate";

export type Source = "daily" | "deploy" | "local";

/** One unaccepted finding, in the shape the `security-findings` artifact carries. */
export interface Finding {
  scanner: "osv" | "zizmor" | "image";
  /** Lockfile, workflow file and line, or image name and digest. */
  where: string;
  package: string;
  version: string | null;
  advisory: string;
  severity: string;
  fixedIn: string | null;
  /**
   * upgrade, override, major-bump, accept or no-fix (osv); update-action or
   * fix-workflow (zizmor); upgrade or accept (image).
   */
  fix: string;
}

/** The `security-findings` artifact, and what `--local` prints. */
export interface SecurityFindings {
  version: 1;
  source: Source;
  /** The run's URL; null for `--local`. */
  run: string | null;
  commit: string;
  at: string;
  findings: Finding[];
  /** Why a scan did not complete; each fails the run like a finding. */
  problems: string[];
  /**
   * Exceptions that accepted nothing in this run, as `<file> <entry>`:
   * osv-scanner.toml entries, and .grype.yaml entries no image matched when
   * every image left a verdict (always in the daily scan, which never reuses
   * a pass; never for `--local`). Information; never fails.
   */
  stale: string[];
}

// ── Reading the scans ──

export function osvFindings(report: FullScanReport): {
  findings: Finding[];
  problems: string[];
  stale: string[];
} {
  return {
    stale: report.staleExceptions.map((id) => `osv-scanner.toml ${id}`),
    findings: report.findings.map((f) => ({
      scanner: "osv",
      where: f.lockfile,
      package: f.package,
      version: f.version,
      advisory: f.advisory,
      severity: f.severity,
      fixedIn: f.fixedIn,
      fix: f.fix,
    })),
    problems: report.problems.map((p) => `OSV scan: ${p}`),
  };
}

interface ZizmorFinding {
  ident: string;
  desc: string;
  ignored?: boolean;
  determinations: { severity: string };
  locations: {
    symbolic: {
      key: { Local?: { verbatim_path?: string; given_path?: string } };
      annotation?: string;
      kind?: string;
    };
    concrete?: {
      location?: { start_point?: { row?: number } };
      feature?: string;
    };
  }[];
  fixes?: { title: string }[];
}

/** zizmor's JSON output (`--format json`), one finding per primary location. */
export function zizmorFindings(findings: ZizmorFinding[]): Finding[] {
  return findings
    .filter((f) => !f.ignored)
    .map((f) => {
      const primary =
        f.locations.find((l) => l.symbolic.kind === "Primary") ??
        f.locations[0];
      if (!primary)
        throw new Error(`zizmor finding ${f.ident} has no location`);
      const local = primary.symbolic.key.Local;
      const path = (local?.verbatim_path ?? local?.given_path ?? "").replace(
        /^\.\//,
        "",
      );
      const row = primary.concrete?.location?.start_point?.row;
      // ref-version-mismatch's primary is the version comment; the action is
      // the Related location's feature, a bare `owner/repo@ref`.
      const related = f.locations
        .find((l) => l.symbolic.kind === "Related")
        ?.concrete?.feature?.trim();
      const uses =
        /uses:\s*(\S+)/.exec(primary.concrete?.feature ?? "")?.[1] ??
        (related && /^[^\s@]+@\S+$/.test(related) ? related : undefined);
      const vulnerable = f.ident === "known-vulnerable-actions";
      return {
        scanner: "zizmor",
        where: row === undefined ? path : `${path}:${row + 1}`,
        package: uses ?? f.ident,
        version: null,
        advisory:
          vulnerable && primary.symbolic.annotation
            ? primary.symbolic.annotation
            : f.ident,
        severity: f.determinations.severity.toLowerCase(),
        fixedIn:
          f.fixes
            ?.map((x) => / to (v?\d[\w.-]*)$/.exec(x.title)?.[1])
            .find(Boolean) ?? null,
        fix: vulnerable ? "update-action" : "fix-workflow",
      } satisfies Finding;
    });
}

interface ImageVerdict {
  image: string;
  digest: string;
  verdict: "pass" | "fail";
  failing: {
    id: string;
    severity: string;
    package: string;
    fixedIn?: string[];
  }[];
  osGap: string | null;
  /** Absent from verdicts written before image-scan.ts checked .grype.yaml. */
  configProblems?: string[];
  /** The .grype.yaml entries that accepted nothing in this image; absent from older verdicts. */
  unmatchedRules?: string[];
}

/**
 * The .grype.yaml entries no image matched, or null when staleness cannot be
 * known: some image has no verdict listing its unmatched entries, or Grype
 * checked none of its OS packages (`osGap`), so an entry for one of them
 * could not have matched.
 */
export function staleImageRules(
  verdicts: ImageVerdict[],
  images: string[],
): string[] | null {
  const judged = images.map((image) => verdicts.find((v) => v.image === image));
  if (judged.some((v) => v?.osGap)) return null;
  const lists = judged.map((v) => v?.unmatchedRules);
  if (!lists.length || lists.some((l) => l === undefined)) return null;
  const [first, ...rest] = lists as string[][];
  return first.filter((rule) => rest.every((l) => l.includes(rule)));
}

export function imageFindings(verdicts: ImageVerdict[]): {
  findings: Finding[];
  problems: string[];
} {
  const findings: Finding[] = [];
  const problems: string[] = [];
  for (const v of verdicts) {
    const where = `${v.image}@${v.digest}`;
    if (v.osGap) problems.push(`Image scan of ${where}: ${v.osGap}`);
    for (const p of v.configProblems ?? [])
      problems.push(`Image scan of ${where}: \`.grype.yaml\` ${p}`);
    for (const f of v.failing) {
      const at = f.package.lastIndexOf("@");
      findings.push({
        scanner: "image",
        where,
        package: at > 0 ? f.package.slice(0, at) : f.package,
        version: at > 0 ? f.package.slice(at + 1) : null,
        advisory: f.id,
        severity: f.severity.toLowerCase(),
        fixedIn: f.fixedIn?.join(", ") || null,
        fix: f.fixedIn?.length ? "upgrade" : "accept",
      });
    }
  }
  return { findings, problems };
}

/** The job results the workflow passes in; empty when this source does not run that scan. */
export interface ScanResults {
  /** security-scan.yml's result, for its osv and zizmor jobs together. */
  scan: string;
  images: string;
  /** Why the images were not scanned, from the job that looks them up. */
  imagesProblem: string;
  /** The latest attempt of each job in this run, from the jobs API. */
  jobs: ScanJob[];
}

export interface ScanJob {
  /** As the jobs API names it: `security-scan / osv`, `image-scan / scan (sandbox)`. */
  name: string;
  conclusion: string | null;
  attempt: number;
}

export interface ApiJob {
  name: string;
  conclusion: string | null;
  run_attempt: number;
  started_at?: string | null;
  completed_at?: string | null;
}

/** Each job's newest attempt, from the jobs of every attempt. */
export function latestJobs(jobs: ApiJob[]): ScanJob[] {
  const latest = new Map<string, ApiJob>();
  const firstAttempt = new Map<string, number>();
  // GitHub can copy completed jobs into a partial rerun with new IDs but unchanged timestamps.
  const executionKey = (job: ApiJob) =>
    job.started_at && job.completed_at
      ? JSON.stringify([job.name, job.started_at, job.completed_at])
      : null;
  for (const job of jobs) {
    if ((latest.get(job.name)?.run_attempt ?? 0) < job.run_attempt)
      latest.set(job.name, job);
    const key = executionKey(job);
    if (key)
      firstAttempt.set(
        key,
        Math.min(firstAttempt.get(key) ?? job.run_attempt, job.run_attempt),
      );
  }
  return [...latest.values()].map((job) => {
    const key = executionKey(job);
    return {
      name: job.name,
      conclusion: job.conclusion,
      attempt: (key ? firstAttempt.get(key) : undefined) ?? job.run_attempt,
    };
  });
}

const readJson = (path: string): unknown =>
  JSON.parse(readFileSync(path, "utf8"));

const passed = (job: ScanJob) =>
  job.conclusion === "success" || job.conclusion === "skipped";

/** The jobs in security-scan.yml. A repo with no lockfile deletes `osv`; one with no workflows, `zizmor`. */
const SCAN_JOBS = ["osv", "zizmor"] as const;

/**
 * Whether this repo's security-scan.yml has the job. When the call succeeded
 * and no job by that name ran, the repo removed it. When the call did not
 * succeed, a missing job may never have started, so it counts as run.
 */
const scanRan = (results: ScanResults, job: (typeof SCAN_JOBS)[number]) =>
  results.scan !== "success" ||
  results.jobs.some((j) => j.name.endsWith(` / ${job}`));

/**
 * The findings and scanner problems in `dir`. A scan that ran must leave its
 * output; one that did not succeed and left none is a problem, never clean.
 * The osv and zizmor outputs are kept per attempt
 * (`security-scan-osv-attempt-<n>`), and only the one from the job's latest
 * attempt counts, so a rerun that fails before writing never reports the
 * previous attempt's findings. Stale exceptions come from the OSV report and,
 * when every image left a verdict in this run (the daily scan never reuses a
 * pass), from the .grype.yaml entries no image matched.
 */
export function collect(
  dir: string,
  results: ScanResults,
): { findings: Finding[]; problems: string[]; stale: string[] } {
  const findings: Finding[] = [];
  const problems: string[] = [];
  const stale: string[] = [];
  const missing = (scan: string, result: string | null | undefined) =>
    problems.push(
      `The ${scan} did not complete (${result || "no result"}), so it found nothing to report. See the run.`,
    );
  const scanOutput = (job: string, file: string): string | null => {
    const latest = results.jobs.find((j) => j.name.endsWith(` / ${job}`));
    if (!latest) return null;
    const path = join(
      dir,
      `security-scan-${job}-attempt-${latest.attempt}`,
      file,
    );
    return existsSync(path) ? path : null;
  };
  const conclusion = (job: string) =>
    results.jobs.find((j) => j.name.endsWith(` / ${job}`))?.conclusion ??
    results.scan;

  if (scanRan(results, "osv")) {
    const osvPath = scanOutput("osv", "osv.json");
    if (osvPath) {
      const osv = osvFindings(readJson(osvPath) as FullScanReport);
      findings.push(...osv.findings);
      problems.push(...osv.problems);
      stale.push(...osv.stale);
    } else missing("OSV scan", conclusion("osv"));
  }

  if (scanRan(results, "zizmor")) {
    const zizmorPath = scanOutput("zizmor", "zizmor.json");
    if (zizmorPath)
      findings.push(...zizmorFindings(readJson(zizmorPath) as ZizmorFinding[]));
    else missing("zizmor online audit", conclusion("zizmor"));
  }

  if (results.imagesProblem) problems.push(results.imagesProblem);
  else if (results.images) {
    const verdicts = existsSync(dir)
      ? readdirSync(dir)
          .filter((d) => d.startsWith("image-scan-"))
          .map((d) => join(dir, d, "verdict.json"))
          .filter(existsSync)
          .map((p) => readJson(p) as ImageVerdict)
      : [];
    const images = imageFindings(verdicts);
    findings.push(...images.findings);
    problems.push(...images.problems);
    // One job per image. A passed job either judged its image or reused an
    // earlier pass; a failed one that kept no failing verdict failed before
    // judging, whatever the other images did.
    const imageJobs = results.jobs.flatMap((j) => {
      const name = / \/ scan \((.+)\)$/.exec(j.name)?.[1];
      return name ? [{ ...j, image: name }] : [];
    });
    for (const job of imageJobs.filter((j) => !passed(j)))
      if (!verdicts.some((v) => v.image === job.image && v.verdict === "fail"))
        missing(`image scan of ${job.image}`, job.conclusion);
    if (!imageJobs.length && results.images !== "success")
      missing("image scan", results.images);
    const staleRules = staleImageRules(
      verdicts,
      imageJobs.map((j) => j.image),
    );
    stale.push(...(staleRules ?? []).map((rule) => `.grype.yaml ${rule}`));
  }
  return { findings, problems, stale };
}

// ── Redacted: which scans passed, nothing else ──

export interface ScanOutcome {
  scan: string;
  passed: boolean;
}

/**
 * Each scan's latest conclusion, for a public repo's run. A failed scan either
 * found something or did not complete; its own job summary has the counts.
 */
export function scanOutcomes(results: ScanResults): ScanOutcome[] {
  const outcomes: ScanOutcome[] = [];
  for (const job of SCAN_JOBS) {
    if (!scanRan(results, job)) continue;
    const latest = results.jobs.find((j) => j.name.endsWith(` / ${job}`));
    outcomes.push({
      scan: job,
      passed: (latest?.conclusion ?? results.scan) === "success",
    });
  }
  if (results.imagesProblem) outcomes.push({ scan: "images", passed: false });
  else if (results.images) {
    const imageJobs = results.jobs.filter((j) =>
      / \/ scan \(.+\)$/.test(j.name),
    );
    outcomes.push({
      scan: "images",
      passed: imageJobs.length
        ? imageJobs.every(passed)
        : results.images === "success",
    });
  }
  return outcomes;
}

export function renderRedactedSummary(
  outcomes: ScanOutcome[],
  problems: string[],
): string {
  const failed = outcomes.some((o) => !o.passed) || problems.length > 0;
  return [
    `## Security scan: ${failed ? "fail" : "pass"}`,
    "",
    "| Scan | Result |",
    "| --- | --- |",
    ...outcomes.map((o) => `| ${o.scan} | ${o.passed ? "pass" : "fail"} |`),
    "",
    ...problems.map((p) => `- ${p}`),
    ...(problems.length ? [""] : []),
    ...(failed
      ? [`${REDACTED_DETAIL} Each scan job's own summary has its counts.`, ""]
      : []),
  ].join("\n");
}

// ── Full: the report and its summary ──

const cell = (s: string) =>
  s.replace(/\s*[\r\n]+\s*/g, " ").replace(/\|/g, "\\|");

const FIX_TEXT: Record<string, string> = {
  upgrade: "upgrade it to the fixed version",
  override:
    "pin the fixed version in `overrides`, or upgrade the package that pulls it in",
  "major-bump": "the fix is in a new major: upgrade across it",
  accept:
    "no fixed release above this version yet: accept it with `no-upstream-fix` (osv-scanner.toml or .grype.yaml), naming the fixed version, the release that brings it and a revisit date, or replace the package",
  "no-fix":
    'no fixed version anywhere: accept it with `no-fix` (osv-scanner.toml or .grype.yaml), saying why it is not exploitable here and when to look again ("revisit by YYYY-MM-DD"), or replace the package',
  remove: "malware: remove the package and rotate anything it could reach",
  "update-action":
    "open the action's pending update from Renovate's dependency dashboard (SHA-pinned actions get no security fast-track)",
  "fix-workflow": "fix the workflow as the zizmor audit describes",
};

const MAX_ROWS = 200;

const named = (f: Finding) =>
  f.version ? `${f.package}@${f.version}` : f.package;

export function renderSummary(report: SecurityFindings): string {
  const { findings, problems } = report;
  const failed = findings.length > 0 || problems.length > 0;
  const lines = [
    `## Security scan: ${failed ? "fail" : "pass"}`,
    "",
    `${findings.length} findings no exception accepts and ${problems.length} scans that did not complete, on \`${report.commit.slice(0, 7)}\` (${report.source}).`,
    "",
  ];
  if (findings.length) {
    lines.push(
      "| Scan | Where | Package | Advisory | Severity | Fixed in | Likely fix |",
      "| --- | --- | --- | --- | --- | --- | --- |",
      ...findings
        .slice(0, MAX_ROWS)
        .map(
          (f) =>
            `| ${f.scanner} | \`${cell(f.where)}\` | \`${cell(named(f))}\` | ${cell(f.advisory)} | ${f.severity} | ${cell(f.fixedIn ?? "none")} | ${f.fix} |`,
        ),
      "",
    );
    if (findings.length > MAX_ROWS)
      lines.push(
        `${findings.length - MAX_ROWS} more are in the \`security-findings\` artifact.`,
        "",
      );
  }
  if (problems.length)
    lines.push(
      "### Scans that did not complete",
      "",
      ...problems.map((p) => `- ${cell(p)}`),
      "",
    );
  const fixes = [...new Set(findings.map((f) => f.fix))];
  if (fixes.length)
    lines.push(
      "### How to fix",
      "",
      ...fixes.map((f) => `- **${f}**: ${FIX_TEXT[f] ?? f}.`),
      "- A fix younger than the release-age wait (7 days, 14 for a major) is accepted with `release-age-wait` and the date it clears.",
      "",
      "Rules: `docs/agents/dependencies.md` (lockfiles and actions) and `docs/agents/docker-images.md` (images).",
      "",
    );
  if (report.stale.length)
    lines.push(
      "### Stale exceptions (information only)",
      "",
      `${report.stale.length} entries accepted no finding in this run: the advisory was fixed, withdrawn or no longer matches, so the entry can likely be removed. They do not fail the run.`,
      "",
      ...report.stale.slice(0, MAX_ROWS).map((s) => `- \`${cell(s)}\``),
      ...(report.stale.length > MAX_ROWS
        ? [
            `- ${report.stale.length - MAX_ROWS} more are in the \`security-findings\` artifact.`,
          ]
        : []),
      "",
    );
  if (failed)
    lines.push(
      "The same findings, machine-readable, are in the `security-findings` artifact.",
      "",
    );
  return lines.join("\n");
}

/** The failing step's log: each finding on its own line, and one error with the counts. */
export function logLines(report: SecurityFindings): string[] {
  const { findings, problems } = report;
  if (!findings.length && !problems.length) return [];
  return [
    ...findings.map(
      (f) =>
        `${f.scanner}: ${named(f)} ${f.advisory} (${f.severity}) in ${f.where}; fixed in ${f.fixedIn ?? "none"}; likely fix: ${f.fix}`,
    ),
    ...problems.map((p) => `::error title=Scan did not complete::${cell(p)}`),
    `::error title=Security scan failed::${findings.length} findings no exception accepts and ${problems.length} scans that did not complete. See the job summary or the security-findings artifact.`,
  ];
}

// ── GitHub ──

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`security-findings: ${name} is required`);
  return value;
}

/** A GET that retries a 5xx, a 429 or a dropped connection twice, then raises the last error. */
async function githubGet(path: string): Promise<unknown> {
  const api = process.env.GITHUB_API_URL ?? "https://api.github.com";
  for (let attempt = 1; ; attempt++) {
    let response: Response;
    try {
      response = await fetch(`${api}${path}`, {
        headers: {
          Authorization: `Bearer ${requireEnv("GH_TOKEN")}`,
          Accept: "application/vnd.github+json",
        },
        signal: AbortSignal.timeout(30_000),
      });
    } catch (err) {
      if (attempt === 3) throw err;
      console.log(
        `::warning::GitHub API GET ${path} failed (${String(err)}); retrying`,
      );
      await new Promise((r) => setTimeout(r, attempt * 5000));
      continue;
    }
    if (response.ok) return response.json();
    if ((response.status >= 500 || response.status === 429) && attempt < 3) {
      console.log(
        `::warning::GitHub API GET ${path} returned ${response.status}; retrying`,
      );
      await new Promise((r) => setTimeout(r, attempt * 5000));
      continue;
    }
    throw new Error(
      `GitHub API GET ${path} returned ${response.status}: ${await response.text()}`,
    );
  }
}

interface WorkflowRun {
  created_at: string;
  html_url: string;
}

// The daily scan runs once a day; two hours of slack covers a queued run.
export const DAILY_MAX_AGE_MS = 26 * 60 * 60 * 1000;

/**
 * Why the daily scan looks stopped, or null: its newest run on the trunk is
 * more than 26 hours old. A workflow with no runs yet has not been rolled out.
 */
export function dailyStaleness(
  runs: WorkflowRun[],
  now: number,
): string | null {
  const newest = runs[0];
  if (!newest) return null;
  const age = now - Date.parse(newest.created_at);
  if (Number.isNaN(age))
    throw new Error(
      `Daily scan run has no valid created_at: ${newest.created_at}`,
    );
  return age > DAILY_MAX_AGE_MS
    ? `The daily scan has not run since ${newest.created_at} (${newest.html_url}); check that its schedule is still enabled.`
    : null;
}

/** The deploy's check that the daily scan is still running; only the deploy source has a schedule to watch. */
async function dailyScanStopped(repo: string): Promise<string | null> {
  const trunk = (
    (await githubGet(`/repos/${repo}`)) as { default_branch: string }
  ).default_branch;
  const { workflow_runs } = (await githubGet(
    `/repos/${repo}/actions/workflows/security-daily.yml/runs?branch=${trunk}&per_page=1`,
  )) as { workflow_runs: WorkflowRun[] };
  return dailyStaleness(workflow_runs, Date.now());
}

function summarize(text: string): void {
  console.log(text);
  if (process.env.GITHUB_STEP_SUMMARY)
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
}

// ── Local: the same report, from this checkout ──

function git(args: string[]): string {
  const res = spawnSync("git", args, { encoding: "utf8" });
  if (res.status !== 0)
    throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

/**
 * The zizmor command line `--local` runs, as security-scan.yml does.
 * `--strict-collection` fails on a workflow zizmor cannot parse, which it
 * otherwise skips while exiting 0.
 */
export const ZIZMOR_ARGS = [
  "--pedantic",
  "--strict-collection",
  "--format",
  "json",
  ".",
];

/** zizmor exits 0 when clean and 10-14 with findings; anything else is a failed run. */
export const zizmorCompleted = (status: number | null) =>
  status === 0 || (status !== null && status >= 10 && status <= 14);

function local(out: string | undefined): void {
  if (!process.env.GH_TOKEN)
    throw new Error(
      "security-findings --local: GH_TOKEN is required for zizmor's online audits. Run it as `GH_TOKEN=$(gh auth token) bun scripts/security-findings.ts --local`.",
    );
  const root = git(["rev-parse", "--show-toplevel"]);
  const dir = mkdtempSync(join(tmpdir(), "security-findings-"));
  try {
    const osvDir = join(dir, "security-scan-osv-attempt-1");
    const zizmorDir = join(dir, "security-scan-zizmor-attempt-1");
    mkdirSync(osvDir);
    mkdirSync(zizmorDir);
    // Progress and errors go to stderr; stdout carries only the report.
    const osv = spawnSync(
      process.execPath,
      [
        "--bun",
        join(root, "scripts/osv-gate.ts"),
        "--full",
        "--json",
        "--out",
        join(osvDir, "osv.json"),
      ],
      { cwd: root, stdio: ["ignore", "ignore", "inherit"] },
    );
    const zizmor = spawnSync("zizmor", ZIZMOR_ARGS, {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
      stdio: ["ignore", "pipe", "inherit"],
    });
    if (zizmor.error)
      console.error(`zizmor could not run: ${zizmor.error.message}`);
    if (zizmorCompleted(zizmor.status))
      writeFileSync(join(zizmorDir, "zizmor.json"), zizmor.stdout);
    const conclusion = (ok: boolean) => (ok ? "success" : "failure");
    const { findings, problems, stale } = collect(dir, {
      scan: "success",
      images: "",
      imagesProblem: "",
      jobs: [
        {
          name: "local / osv",
          conclusion: conclusion(osv.status === 0),
          attempt: 1,
        },
        {
          name: "local / zizmor",
          conclusion: conclusion(zizmor.status === 0),
          attempt: 1,
        },
      ],
    });
    const report: SecurityFindings = {
      version: 1,
      source: "local",
      run: null,
      commit: git(["rev-parse", "HEAD"]),
      at: new Date().toISOString(),
      findings,
      problems,
      stale,
    };
    const json = `${JSON.stringify(report, null, 2)}\n`;
    if (out) writeFileSync(out, json);
    process.stdout.write(json);
    if (findings.length || problems.length) process.exitCode = 1;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function main(argv: string[]): Promise<void> {
  const option = (name: string) => {
    const i = argv.indexOf(name);
    if (i === -1) return undefined;
    const value = argv[i + 1];
    if (!value) throw new Error(`security-findings: ${name} needs a value`);
    return value;
  };
  const required = (name: string) => {
    const value = option(name);
    if (!value) throw new Error(`security-findings: ${name} is required`);
    return value;
  };
  if (argv.includes("--local")) return local(option("--out"));
  const source = required("--source");
  if (source !== "daily" && source !== "deploy")
    throw new Error(`security-findings: --source must be daily or deploy`);
  const redact = argv.includes("--redact");
  const repo = requireEnv("GH_REPO");
  // Every attempt's jobs: a partial rerun lists only the jobs it reran under
  // `filter=latest`, and the scanners it did not rerun still count.
  const { jobs } = (await githubGet(
    `/repos/${repo}/actions/runs/${requireEnv("GITHUB_RUN_ID")}/jobs?filter=all&per_page=100`,
  )) as { jobs: ApiJob[] };
  const results: ScanResults = {
    scan: process.env.SCAN_RESULT ?? "",
    images: process.env.IMAGES_RESULT ?? "",
    imagesProblem: process.env.IMAGES_PROBLEM ?? "",
    jobs: latestJobs(jobs),
  };
  const outcome = judge({
    source,
    results,
    stopped: source === "deploy" ? await dailyScanStopped(repo) : null,
    ...(redact
      ? { redact: true }
      : {
          redact: false,
          dir: required("--dir"),
          run: requireEnv("RUN_URL"),
          commit: requireEnv("COMMIT"),
        }),
  });
  if (outcome.report)
    writeFileSync(
      required("--out"),
      `${JSON.stringify(outcome.report, null, 2)}\n`,
    );
  summarize(outcome.summary);
  for (const line of outcome.log) console.log(line);
  if (outcome.failed) process.exitCode = 1;
}

export type JudgeInput = {
  source: "daily" | "deploy";
  results: ScanResults;
  /** Why the daily scan looks stopped (deploy source only). */
  stopped: string | null;
} & (
  | { redact: true }
  | { redact: false; dir: string; run: string; commit: string }
);

export interface Outcome {
  summary: string;
  log: string[];
  /** The `security-findings` artifact; null when redacted. */
  report: SecurityFindings | null;
  failed: boolean;
}

/** What a CI run reports and whether it fails: on any finding, or any scan that did not complete. */
export function judge(input: JudgeInput): Outcome {
  if (input.redact) {
    const outcomes = scanOutcomes(input.results);
    const problems = input.stopped ? [input.stopped] : [];
    const failing = outcomes.filter((o) => !o.passed).length;
    const failed = failing > 0 || problems.length > 0;
    return {
      summary: renderRedactedSummary(outcomes, problems),
      log: failed
        ? [
            `::error title=Security scan failed::${failing} of ${outcomes.length} scans did not pass${problems.length ? ", and the daily scan has stopped" : ""}. ${REDACTED_DETAIL}`,
          ]
        : [],
      report: null,
      failed,
    };
  }
  const { findings, problems, stale } = collect(input.dir, input.results);
  if (input.stopped) problems.push(input.stopped);
  const report: SecurityFindings = {
    version: 1,
    source: input.source,
    run: input.run,
    commit: input.commit,
    at: new Date().toISOString(),
    findings,
    problems,
    stale,
  };
  const log = logLines(report);
  return {
    summary: renderSummary(report),
    log,
    report,
    failed: log.length > 0,
  };
}

if (import.meta.main) await main(process.argv.slice(2));
