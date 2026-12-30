import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { FullScanReport } from "./osv-gate";
import {
  collect,
  dailyStaleness,
  type Finding,
  imageFindings,
  judge,
  latestJobs,
  renderSummary,
  type ScanJob,
  type ScanResults,
  scanOutcomes,
  ZIZMOR_ARGS,
  zizmorCompleted,
  zizmorFindings,
} from "./security-findings";

const RUN = "https://github.com/o/r/actions/runs/1";

const finding = (overrides: Partial<Finding> = {}): Finding => ({
  scanner: "osv",
  where: "bun.lock",
  package: "tar",
  version: "7.5.24",
  advisory: "GHSA-1",
  severity: "high",
  fixedIn: "8.0.2",
  fix: "major-bump",
  ...overrides,
});

const osv: FullScanReport = {
  scanner: "osv",
  lockfiles: ["bun.lock"],
  findings: [
    {
      lockfile: "bun.lock",
      package: "tar",
      version: "7.5.24",
      advisory: "GHSA-1",
      aliases: ["GHSA-1"],
      severity: "high",
      score: 7.2,
      fixedIn: "8.0.2",
      direct: true,
      fix: "major-bump",
      summary: "s",
    },
  ],
  problems: [],
  staleExceptions: [],
};

const job = (
  name: string,
  conclusion: string | null = "success",
  attempt = 1,
): ScanJob => ({ name, conclusion, attempt });
const scanJobs = (conclusion = "success", attempt = 1) => [
  job("security-scan / osv", conclusion, attempt),
  job("security-scan / zizmor", conclusion, attempt),
];

let dir: string;
afterEach(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
const newDir = () => (dir = mkdtempSync(join(tmpdir(), "findings-")));
const write = (path: string, value: unknown) => {
  mkdirSync(join(dir, path, ".."), { recursive: true });
  writeFileSync(join(dir, path), JSON.stringify(value));
};

describe("zizmorFindings", () => {
  it("reads a known-vulnerable action with its advisory and fix", () => {
    const [f] = zizmorFindings([
      {
        ident: "known-vulnerable-actions",
        desc: "action has a known vulnerability",
        determinations: { severity: "High" },
        locations: [
          {
            symbolic: {
              key: { Local: { verbatim_path: "./.github/workflows/t.yml" } },
              annotation: "GHSA-cxww-7g56-2vh6",
              kind: "Primary",
            },
            concrete: {
              location: { start_point: { row: 7 } },
              feature:
                "uses: actions/download-artifact@f44cd7b40bfd40b6aa1cc1b9b5b7bf03d3c67110",
            },
          },
        ],
        fixes: [{ title: "upgrade actions/download-artifact to v4.1.3" }],
      },
    ]);
    expect(f).toEqual({
      scanner: "zizmor",
      where: ".github/workflows/t.yml:8",
      package:
        "actions/download-artifact@f44cd7b40bfd40b6aa1cc1b9b5b7bf03d3c67110",
      version: null,
      advisory: "GHSA-cxww-7g56-2vh6",
      severity: "high",
      fixedIn: "v4.1.3",
      fix: "update-action",
    });
  });

  it("names the action of a ref-version-mismatch from its Related location", () => {
    // zizmor 1.32.0: the primary location is only the version comment.
    const step =
      "uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v3.0.0\n";
    const at = (kind: string, feature: string) => ({
      symbolic: {
        key: { Local: { verbatim_path: "./.github/workflows/t.yml" } },
        kind,
      },
      concrete: { location: { start_point: { row: 7 } }, feature },
    });
    const [f] = zizmorFindings([
      {
        ident: "ref-version-mismatch",
        desc: "detects commit SHAs that don't match their version comment tags",
        determinations: { severity: "Medium" },
        locations: [
          at("Hidden", step),
          at(
            "Related",
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
          ),
          at("Primary", "v3.0.0"),
        ],
      },
    ]);
    expect(f).toMatchObject({
      where: ".github/workflows/t.yml:8",
      package: "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
      advisory: "ref-version-mismatch",
      fix: "fix-workflow",
    });
  });

  it("leaves out ignored findings and names other audits by their ident", () => {
    const base = {
      desc: "d",
      determinations: { severity: "Medium" },
      locations: [{ symbolic: { key: { Local: { given_path: "w.yml" } } } }],
    };
    expect(
      zizmorFindings([
        { ...base, ident: "impostor-commit" },
        { ...base, ident: "artipacked", ignored: true },
      ]),
    ).toMatchObject([
      { advisory: "impostor-commit", where: "w.yml", fix: "fix-workflow" },
    ]);
  });
});

describe("ZIZMOR_ARGS", () => {
  it("fails on a workflow zizmor cannot parse, here and in security-scan.yml", () => {
    expect(ZIZMOR_ARGS).toContain("--strict-collection");
    const workflow = readFileSync(
      join(__dirname, "../.github/workflows/security-scan.yml"),
      "utf8",
    );
    expect(workflow).toContain(`zizmor ${ZIZMOR_ARGS.join(" ")} >`);
  });
});

describe("imageFindings", () => {
  it("splits the package, keeps the fix and reports an OS coverage gap", () => {
    expect(
      imageFindings([
        {
          image: "sandbox",
          digest: "sha256:aa",
          verdict: "fail",
          failing: [
            {
              id: "CVE-1",
              severity: "Critical",
              package: "@scope/pkg@1.0.0",
              fixedIn: ["1.0.1"],
            },
          ],
          osGap: "Grype has no data for x:1",
        },
      ]),
    ).toEqual({
      findings: [
        finding({
          scanner: "image",
          where: "sandbox@sha256:aa",
          package: "@scope/pkg",
          version: "1.0.0",
          advisory: "CVE-1",
          severity: "critical",
          fixedIn: "1.0.1",
          fix: "upgrade",
        }),
      ],
      problems: ["Image scan of sandbox@sha256:aa: Grype has no data for x:1"],
    });
  });
});

describe("collect", () => {
  const verdict = (image: string, result: "pass" | "fail") => ({
    image,
    digest: `sha256:${image}`,
    verdict: result,
    failing:
      result === "fail"
        ? [{ id: "CVE-1", severity: "High", package: "openssl@3.0.0" }]
        : [],
    osGap: null,
  });

  it("reads every scan that kept its output", () => {
    dir = mkdtempSync(join(tmpdir(), "findings-"));
    write("security-scan-osv-attempt-1/osv.json", osv);
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    write(
      "image-scan-pass-sha256-aa-policy-p/verdict.json",
      verdict("sandbox", "pass"),
    );
    expect(
      collect(dir, {
        scan: "failure",
        images: "success",
        imagesProblem: "",
        jobs: [...scanJobs("failure"), job("image-scan / scan (sandbox)")],
      }),
    ).toEqual({ findings: [finding()], problems: [], stale: [] });
  });

  it("fails the report on an image verdict that failed only on .grype.yaml", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", { ...osv, findings: [] });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    write("image-scan-fail-sha256-aa-policy-p/verdict.json", {
      ...verdict("sandbox", "pass"),
      verdict: "fail",
      configProblems: [
        "ignore[0] waited for a release that cleared the wait on 2026-12-03; land the upgrade and remove the entry",
      ],
    });
    expect(
      collect(dir, {
        scan: "success",
        images: "failure",
        imagesProblem: "",
        jobs: [...scanJobs(), job("image-scan / scan (sandbox)", "failure")],
      }),
    ).toEqual({
      findings: [],
      problems: [
        "Image scan of sandbox@sha256:sandbox: `.grype.yaml` ignore[0] waited for a release that cleared the wait on 2026-12-03; land the upgrade and remove the entry",
      ],
      stale: [],
    });
  });

  it("reports stale exceptions without failing: osv-scanner.toml entries, and .grype.yaml entries no image matched", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", {
      ...osv,
      findings: [],
      staleExceptions: ["GHSA-gone"],
    });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    write("image-scan-pass-sha256-api-policy-p/verdict.json", {
      ...verdict("api", "pass"),
      unmatchedRules: [
        "GHSA-a tar",
        "GHSA-b npm",
        "every finding /usr/bin/ffuf",
      ],
    });
    write("image-scan-pass-sha256-sandbox-policy-p/verdict.json", {
      ...verdict("sandbox", "pass"),
      unmatchedRules: ["GHSA-a tar", "GHSA-b npm"],
    });
    const jobs = [
      ...scanJobs(),
      job("image-scan / scan (api)"),
      job("image-scan / scan (sandbox)"),
    ];
    expect(
      collect(dir, {
        scan: "success",
        images: "success",
        imagesProblem: "",
        jobs,
      }),
    ).toEqual({
      findings: [],
      problems: [],
      stale: [
        "osv-scanner.toml GHSA-gone",
        ".grype.yaml GHSA-a tar",
        ".grype.yaml GHSA-b npm",
      ],
    });
    // An image whose OS packages Grype could not check proves nothing stale.
    write("image-scan-pass-sha256-sandbox-policy-p/verdict.json", {
      ...verdict("sandbox", "pass"),
      osGap: "Grype has no vulnerability data for debian:14 (900 OS packages)",
      unmatchedRules: ["GHSA-a tar", "GHSA-b npm"],
    });
    expect(
      collect(dir, {
        scan: "success",
        images: "success",
        imagesProblem: "",
        jobs,
      }).stale,
    ).toEqual(["osv-scanner.toml GHSA-gone"]);
    write("image-scan-pass-sha256-sandbox-policy-p/verdict.json", {
      ...verdict("sandbox", "pass"),
      unmatchedRules: ["GHSA-a tar", "GHSA-b npm"],
    });
    // An image with no verdict in this run might be the one an entry matches.
    expect(
      collect(dir, {
        scan: "success",
        images: "success",
        imagesProblem: "",
        jobs: [...jobs, job("image-scan / scan (web)")],
      }).stale,
    ).toEqual(["osv-scanner.toml GHSA-gone"]);
  });

  it("reports a scan that left no output as incomplete, never clean", () => {
    dir = mkdtempSync(join(tmpdir(), "findings-"));
    const { findings, problems } = collect(dir, {
      scan: "cancelled",
      images: "failure",
      imagesProblem: "",
      jobs: [],
    });
    expect(findings).toEqual([]);
    expect(problems).toEqual([
      "The OSV scan did not complete (cancelled), so it found nothing to report. See the run.",
      "The zizmor online audit did not complete (cancelled), so it found nothing to report. See the run.",
      "The image scan did not complete (failure), so it found nothing to report. See the run.",
    ]);
  });

  it("reads only the latest attempt's output, so a failed rerun is never reported from the attempt before it", () => {
    dir = mkdtempSync(join(tmpdir(), "findings-"));
    write("security-scan-osv-attempt-1/osv.json", osv);
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const { findings, problems } = collect(dir, {
      scan: "failure",
      images: "",
      imagesProblem: "",
      jobs: [
        job("security-scan / osv", "failure", 2),
        job("security-scan / zizmor", "success", 1),
      ],
    });
    expect(findings).toEqual([]);
    expect(problems).toEqual([
      "The OSV scan did not complete (failure), so it found nothing to report. See the run.",
    ]);
  });

  it("reports an image that failed before judging even when another image failed with findings", () => {
    dir = mkdtempSync(join(tmpdir(), "findings-"));
    write("security-scan-osv-attempt-1/osv.json", { ...osv, findings: [] });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    write(
      "image-scan-fail-sha256-api-policy-p/verdict.json",
      verdict("api", "fail"),
    );
    const { findings, problems } = collect(dir, {
      scan: "success",
      images: "failure",
      imagesProblem: "",
      jobs: [
        ...scanJobs(),
        job("image-scan / scan (api)", "failure"),
        job("image-scan / scan (sandbox)", "failure"),
        // A pass reused from an earlier run keeps no verdict in this one.
        job("image-scan / scan (web)", "success"),
      ],
    });
    expect(findings.map((f) => f.where)).toEqual(["api@sha256:api"]);
    expect(problems).toEqual([
      "The image scan of sandbox did not complete (failure), so it found nothing to report. See the run.",
    ]);
  });

  it("takes the reason images were not scanned, and skips images for the deploy source", () => {
    dir = mkdtempSync(join(tmpdir(), "findings-"));
    write("security-scan-osv-attempt-1/osv.json", { ...osv, findings: [] });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    expect(
      collect(dir, {
        scan: "success",
        images: "skipped",
        imagesProblem: "Image scan: none kept",
        jobs: scanJobs(),
      }).problems,
    ).toEqual(["Image scan: none kept"]);
    expect(
      collect(dir, {
        scan: "success",
        images: "",
        imagesProblem: "",
        jobs: scanJobs(),
      }),
    ).toEqual({
      findings: [],
      problems: [],
      stale: [],
    });
  });
});

describe("latestJobs", () => {
  it("reads the original artifact for a job carried into a partial rerun", () => {
    newDir();
    write("security-scan-osv-attempt-2/osv.json", { ...osv, findings: [] });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const zizmor = {
      name: "security-scan / zizmor",
      conclusion: "success",
      started_at: "2026-12-18T19:58:55Z",
      completed_at: "2026-12-18T19:59:17Z",
    };
    const jobs = latestJobs([
      { ...zizmor, run_attempt: 2 },
      { name: "security-scan / osv", conclusion: "success", run_attempt: 2 },
      { ...zizmor, run_attempt: 1 },
    ]);

    expect(
      collect(dir, { scan: "success", images: "", imagesProblem: "", jobs }),
    ).toEqual({ findings: [], problems: [], stale: [] });
  });

  it("keeps each job's newest attempt, including jobs a partial rerun left alone", () => {
    expect(
      latestJobs([
        { name: "security-scan / osv", conclusion: "failure", run_attempt: 1 },
        {
          name: "security-scan / zizmor",
          conclusion: "failure",
          run_attempt: 1,
        },
        {
          name: "security-scan / zizmor",
          conclusion: "failure",
          run_attempt: 2,
        },
        { name: "report", conclusion: "success", run_attempt: 2 },
      ]),
    ).toEqual([
      { name: "security-scan / osv", conclusion: "failure", attempt: 1 },
      { name: "security-scan / zizmor", conclusion: "failure", attempt: 2 },
      { name: "report", conclusion: "success", attempt: 2 },
    ]);
  });
});

describe("dailyStaleness", () => {
  const now = Date.parse("2026-12-05T15:00:00Z");
  it("is quiet before the first run and within 26 hours of the last", () => {
    expect(dailyStaleness([], now)).toBeNull();
    expect(
      dailyStaleness(
        [{ created_at: "2026-12-04T14:00:00Z", html_url: "u" }],
        now,
      ),
    ).toBeNull();
  });
  it("reports a schedule that stopped", () => {
    expect(
      dailyStaleness(
        [{ created_at: "2026-12-04T12:00:00Z", html_url: "u" }],
        now,
      ),
    ).toMatch(/has not run since 2026-12-04T12:00:00Z/);
  });
});

describe("collect, in a repo without one of the scans", () => {
  it("skips a scan job the repo removed, but not one that never started", () => {
    newDir();
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const zizmorOnly = [job("security-scan / zizmor")];
    expect(
      collect(dir, {
        scan: "success",
        images: "",
        imagesProblem: "",
        jobs: zizmorOnly,
      }),
    ).toEqual({ findings: [], problems: [], stale: [] });
    expect(
      collect(dir, {
        scan: "failure",
        images: "",
        imagesProblem: "",
        jobs: zizmorOnly,
      }).problems,
    ).toEqual([
      "The OSV scan did not complete (failure), so it found nothing to report. See the run.",
    ]);
  });
});

const results = (overrides: Partial<ScanResults> = {}): ScanResults => ({
  scan: "success",
  images: "",
  imagesProblem: "",
  jobs: scanJobs(),
  ...overrides,
});

describe("judge: the daily run", () => {
  const full = (r: ScanResults, stopped: string | null = null) =>
    judge({
      source: "daily",
      results: r,
      stopped,
      redact: false,
      dir,
      run: RUN,
      commit: "abcdef1234567",
    });

  it("passes and keeps an empty report when every scan is clean", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", { ...osv, findings: [] });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const outcome = full(results());
    expect(outcome.failed).toBe(false);
    expect(outcome.log).toEqual([]);
    expect(outcome.report).toMatchObject({
      version: 1,
      source: "daily",
      run: RUN,
      commit: "abcdef1234567",
      findings: [],
      problems: [],
    });
    expect(outcome.summary).toContain("## Security scan: pass");
    expect(outcome.summary).not.toContain("Stale exceptions");
  });

  it("passes with stale exceptions, listing them in the summary and report", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", {
      ...osv,
      findings: [],
      staleExceptions: ["GHSA-gone"],
    });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const outcome = full(results());
    expect(outcome.failed).toBe(false);
    expect(outcome.log).toEqual([]);
    expect(outcome.report?.stale).toEqual(["osv-scanner.toml GHSA-gone"]);
    expect(outcome.summary).toContain("## Security scan: pass");
    expect(outcome.summary).toContain(
      "### Stale exceptions (information only)",
    );
    expect(outcome.summary).toContain("- `osv-scanner.toml GHSA-gone`");
  });

  it("fails on a finding, with the detail in the log, summary and report", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", osv);
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const outcome = full(
      results({
        scan: "failure",
        jobs: [
          job("security-scan / osv", "failure"),
          job("security-scan / zizmor"),
        ],
      }),
    );
    expect(outcome.failed).toBe(true);
    expect(outcome.report?.findings).toEqual([finding()]);
    expect(outcome.log).toEqual([
      "osv: tar@7.5.24 GHSA-1 (high) in bun.lock; fixed in 8.0.2; likely fix: major-bump",
      "::error title=Security scan failed::1 findings no exception accepts and 0 scans that did not complete. See the job summary or the security-findings artifact.",
    ]);
    expect(outcome.summary).toContain(
      "| osv | `bun.lock` | `tar@7.5.24` | GHSA-1 | high | 8.0.2 | major-bump |",
    );
  });

  it("fails on a scanner that did not complete, even with no findings", () => {
    newDir();
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const outcome = full(
      results({
        scan: "failure",
        jobs: [
          job("security-scan / osv", "failure"),
          job("security-scan / zizmor"),
        ],
      }),
    );
    expect(outcome.failed).toBe(true);
    expect(outcome.report?.findings).toEqual([]);
    expect(outcome.report?.problems).toEqual([
      "The OSV scan did not complete (failure), so it found nothing to report. See the run.",
    ]);
    expect(outcome.log).toContain(
      "::error title=Scan did not complete::The OSV scan did not complete (failure), so it found nothing to report. See the run.",
    );
    expect(outcome.summary).toContain("### Scans that did not complete");
  });

  it("fails the deploy's report when the daily scan has stopped", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", { ...osv, findings: [] });
    write("security-scan-zizmor-attempt-1/zizmor.json", []);
    const outcome = judge({
      source: "deploy",
      results: results(),
      stopped: "The daily scan has not run since X",
      redact: false,
      dir,
      run: RUN,
      commit: "abcdef1234567",
    });
    expect(outcome.failed).toBe(true);
    expect(outcome.report?.problems).toEqual([
      "The daily scan has not run since X",
    ]);
  });
});

describe("judge: redacted, for a public repo", () => {
  const redacted = (r: ScanResults) =>
    judge({ source: "daily", results: r, stopped: null, redact: true });

  it("shows only pass or fail per scan, and keeps no report", () => {
    const outcome = redacted(
      results({
        scan: "failure",
        jobs: [
          job("security-scan / osv", "failure"),
          job("security-scan / zizmor"),
        ],
      }),
    );
    expect(outcome.failed).toBe(true);
    expect(outcome.report).toBeNull();
    expect(outcome.summary).toContain("| osv | fail |");
    expect(outcome.summary).toContain("| zizmor | pass |");
    expect(outcome.summary).toContain("security-findings.ts --local");
    expect(outcome.log).toEqual([
      expect.stringMatching(
        /^::error title=Security scan failed::1 of 2 scans did not pass\. /,
      ),
    ]);
  });

  it("names no advisory, package or path even when the artifacts hold findings", () => {
    newDir();
    write("security-scan-osv-attempt-1/osv.json", osv);
    const outcome = redacted(
      results({ scan: "failure", jobs: scanJobs("failure") }),
    );
    const text = [outcome.summary, ...outcome.log].join("\n");
    for (const secret of ["GHSA-1", "tar", "bun.lock", "8.0.2"])
      expect(text).not.toContain(secret);
  });

  it("passes when every scan passed", () => {
    const outcome = redacted(results());
    expect(outcome.failed).toBe(false);
    expect(outcome.log).toEqual([]);
    expect(outcome.summary).toContain("## Security scan: pass");
  });
});

describe("scanOutcomes", () => {
  it("judges each scan by its latest attempt, and a scan that never started as failed", () => {
    expect(
      scanOutcomes(
        results({
          scan: "failure",
          images: "failure",
          jobs: [
            job("security-scan / osv", "success", 2),
            job("security-scan / zizmor", "failure", 1),
            job("image-scan / scan (api)", "success"),
            job("image-scan / scan (web)", "failure"),
          ],
        }),
      ),
    ).toEqual([
      { scan: "osv", passed: true },
      { scan: "zizmor", passed: false },
      { scan: "images", passed: false },
    ]);
    expect(scanOutcomes(results({ scan: "cancelled", jobs: [] }))).toEqual([
      { scan: "osv", passed: false },
      { scan: "zizmor", passed: false },
    ]);
  });
});

describe("renderSummary", () => {
  it("keeps text inside its table cell and explains each fix", () => {
    const summary = renderSummary({
      version: 1,
      source: "daily",
      run: RUN,
      commit: "abcdef1234567",
      at: "2026-12-04T14:00:00.000Z",
      findings: [
        finding({ advisory: "a|b\nc" }),
        finding({
          scanner: "zizmor",
          where: "a.yml:3",
          package: "x/y@abc",
          version: null,
          advisory: "GHSA-z",
          fix: "update-action",
          fixedIn: "v2.0.1",
        }),
        finding({ advisory: "GHSA-n", fixedIn: null, fix: "no-fix" }),
      ],
      problems: [],
      stale: [],
    });
    expect(summary).toContain(
      "- **no-fix**: no fixed version anywhere: accept it with `no-fix`",
    );
    expect(summary).toContain('"revisit by YYYY-MM-DD"');
    expect(summary).toContain("a\\|b c");
    expect(summary).toContain("Renovate's dependency dashboard");
    expect(summary).toContain("release-age-wait");
    expect(summary).toContain("`security-findings` artifact");
  });
});

describe("zizmorCompleted", () => {
  it("counts a clean run and a run with findings, and nothing else", () => {
    expect([0, 10, 14].map(zizmorCompleted)).toEqual([true, true, true]);
    expect([1, 2, 9, 15, null].map(zizmorCompleted)).toEqual([
      false,
      false,
      false,
      false,
      false,
    ]);
  });
});
