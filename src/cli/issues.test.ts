import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { format } from "node:util";
import { describe, expect, it, vi } from "vitest";
import { config } from "../core/config";
import { runIssuesCommand } from "./issues";

const CLI = join(import.meta.dirname, "../cli.ts");

async function runIssues(args: string[], apiUrl?: string) {
  let stdout = "";
  let stderr = "";
  const log = vi.spyOn(console, "log").mockImplementation((...args) => {
    stdout += `${format(...args)}\n`;
  });
  const error = vi.spyOn(console, "error").mockImplementation((...args) => {
    stderr += `${format(...args)}\n`;
  });
  const getConfig = vi.spyOn(config, "get").mockImplementation(async () => {
    if (!apiUrl) throw new Error("Unexpected API request");
    return { responsibleUseAccepted: false, pensarAPIKey: "test-key" };
  });
  const previousExitCode = process.exitCode;
  process.exitCode = undefined;
  if (apiUrl) vi.stubEnv("PENSAR_API_URL", apiUrl);
  try {
    await runIssuesCommand(args);
    return { status: Number(process.exitCode ?? 0), stdout, stderr };
  } finally {
    process.exitCode = previousExitCode;
    vi.unstubAllEnvs();
    getConfig.mockRestore();
    error.mockRestore();
    log.mockRestore();
  }
}

async function runIssuesSubprocess(
  args: string[],
  apiUrl = "http://127.0.0.1:0",
  stdin = "",
) {
  const home = mkdtempSync(join(tmpdir(), "pensar-issues-"));
  let stdout = "";
  let stderr = "";
  try {
    const status = await new Promise<number | null>((resolve, reject) => {
      const child = spawn("bun", [CLI, "issues", ...args], {
        env: {
          ...process.env,
          HOME: home,
          USERPROFILE: home,
          OTEL_SDK_DISABLED: "true",
          PENSAR_API_KEY: "test-key",
          PENSAR_API_URL: apiUrl,
        },
        stdio: ["pipe", "pipe", "pipe"],
      });
      child.stdin.end(stdin);
      child.stdout.on("data", (data) => {
        stdout += data.toString();
      });
      child.stderr.on("data", (data) => {
        stderr += data.toString();
      });
      child.on("error", reject);
      child.on("close", resolve);
    });
    return { status, stdout, stderr };
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

async function captureRequest(
  args: string[],
  response: unknown = { success: true, issue: {} },
  statusCode = 200,
  stdin?: string,
) {
  let request:
    | { method?: string; url?: string; body: Record<string, unknown> }
    | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      request = {
        method: req.method,
        url: req.url,
        body: JSON.parse(Buffer.concat(chunks).toString("utf-8") || "{}"),
      };
      res.writeHead(statusCode, { "Content-Type": "application/json" });
      res.end(JSON.stringify(response));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    if (address === null || typeof address === "string") {
      throw new Error("no port");
    }
    const apiUrl = `http://127.0.0.1:${address.port}`;
    const result =
      stdin === undefined
        ? await runIssues(args, apiUrl)
        : await runIssuesSubprocess(args, apiUrl, stdin);
    expect(result.status).toBe(statusCode < 400 ? 0 : 1);
    if (!request) throw new Error("CLI sent no request");
    return { ...request, ...result };
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
      server.closeAllConnections();
    });
  }
}

describe("pensar issues CLI", () => {
  it("routes issue help from the CLI entry point", async () => {
    const { status, stdout, stderr } = await runIssuesSubprocess(["--help"]);
    expect(status).toBe(0);
    expect(stdout).toContain("pensar issues — Manage security issues");
    expect(stderr).toBe("");
  });

  it("preserves the exit status for invalid arguments at the CLI entry point", async () => {
    const { status, stderr } = await runIssuesSubprocess(["get"]);
    expect(status).toBe(1);
    expect(stderr).toContain("issue ID is required");
  });

  it("documents the label and Console url on issue details", async () => {
    const { status, stdout } = await runIssues(["--help"]);

    expect(status).toBe(0);
    expect(stdout).toContain('Issue details include "label"');
    expect(stdout).toContain("issue in the Console");
  });

  it.each([
    "get",
    "evidence",
    "retests",
    "update",
    "retest",
    "link-pr",
    "prs",
    "comments",
    "comment",
  ])("prints help for `%s --help` instead of treating it as an issue id", async (sub) => {
    const { status, stdout, stderr } = await runIssues([sub, "--help"]);

    expect(status).toBe(0);
    expect(stdout).toContain("pensar issues — Manage security issues");
    expect(stderr).toBe("");
  });

  it.each([
    "VULN-000123",
    "11111111-1111-4111-8111-111111111111",
  ])("launches a retest for %s through the existing API", async (issueId) => {
    const request = await captureRequest(["retest", issueId]);
    expect(request.method).toBe("POST");
    expect(request.url).toBe(`/issues/${issueId}/retest`);
    expect(request.body).toEqual({});
  });

  it("retests the remediation version named with --remediation-id", async () => {
    const remediationId = "44444444-4444-4444-8444-444444444444";
    const request = await captureRequest([
      "retest",
      "VULN-000123",
      "--remediation-id",
      remediationId,
    ]);
    expect(request.url).toBe("/issues/VULN-000123/retest");
    expect(request.body).toEqual({ remediationId });
  });

  it("links a pull request to the remediation version it applies", async () => {
    const remediationId = "44444444-4444-4444-8444-444444444444";
    const url = "https://github.com/acme/app/pull/42";
    const request = await captureRequest([
      "link-pr",
      "VULN-000123",
      "--remediation-id",
      remediationId,
      "--url",
      url,
    ]);
    expect(request.method).toBe("POST");
    expect(request.url).toBe("/issues/VULN-000123/pull-requests");
    expect(request.body).toEqual({ url, remediationId });
  });

  it("accepts --remediation-id=<id> on retest and link-pr", async () => {
    const remediationId = "44444444-4444-4444-8444-444444444444";
    const retest = await captureRequest([
      "retest",
      "VULN-000123",
      `--remediation-id=${remediationId}`,
    ]);
    expect(retest.body).toEqual({ remediationId });
    const url = "https://github.com/acme/app/pull/42";
    const link = await captureRequest([
      "link-pr",
      "VULN-000123",
      "--url",
      url,
      `--remediation-id=${remediationId}`,
    ]);
    expect(link.body).toEqual({ url, remediationId });
  });

  it.each([
    [
      ["retest", "VULN-000123", "--remediation-id="],
      "--remediation-id needs a value",
    ],
    [
      ["retest", "VULN-000123", "--remediation-id"],
      "--remediation-id needs a value",
    ],
    [
      [
        "retest",
        "VULN-000123",
        "--remediation-id",
        "--url",
        "https://x.test/pr/1",
      ],
      "--remediation-id needs a value",
    ],
    [
      [
        "retest",
        "VULN-000123",
        "--remediation-id=44444444-4444-4444-8444-444444444444",
        "--remediation-id",
        "55555555-5555-4555-8555-555555555555",
      ],
      "--remediation-id is given more than once",
    ],
    [
      [
        "link-pr",
        "VULN-000123",
        "--url",
        "https://x.test/pr/1",
        "--remediation-id",
      ],
      "--remediation-id needs a value",
    ],
    [
      [
        "link-pr",
        "VULN-000123",
        "--url",
        "https://x.test/pr/1",
        "--url",
        "https://x.test/pr/2",
      ],
      "--url is given more than once",
    ],
    [
      ["retest", "VULN-000123", "VULN-000124"],
      'unexpected argument "VULN-000124"',
    ],
    [["get", "VULN-000123", "--jsn"], "unknown option --jsn"],
    [["comment", "VULN-000123", "--body="], "--body needs a value"],
    [["get", "VULN-000123", "--json=yes"], "--json takes no value"],
  ])("refuses %j, naming the offending flag or argument", async (args, message) => {
    const { status, stderr } = await runIssues(args);
    expect(status).toBe(1);
    expect(stderr).toContain(`Error: ${message}`);
    expect(stderr).not.toContain("issue ID");
    expect(stderr).toContain("Usage: pensar issues");
  });

  it("requires an issue ID to launch a retest", async () => {
    const { status, stderr } = await runIssues(["retest"]);
    expect(status).toBe(1);
    expect(stderr).toContain("Usage: pensar issues retest <issueId>");
  });

  it("documents the close disposition on update", async () => {
    const { status, stdout } = await runIssues(["--help"]);

    expect(status).toBe(0);
    expect(stdout).toContain("--disposition <value>");
    expect(stdout).toContain("resolved, duplicate, wont-fix");
    expect(stdout).toContain("--duplicate-of <issueId>");
  });

  it("rejects a disposition outside the accepted set, naming the set", async () => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000001",
      "--disposition",
      "other",
    ]);

    expect(status).toBe(1);
    expect(stderr).toContain('invalid --disposition "other"');
    expect(stderr).toContain(
      "resolved, duplicate, wont-fix, out-of-scope, risk-accepted",
    );
  });

  it("requires --duplicate-of to close as a duplicate", async () => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000001",
      "--status",
      "closed",
      "--disposition",
      "duplicate",
    ]);

    expect(status).toBe(1);
    expect(stderr).toContain(
      "--disposition duplicate requires --duplicate-of <issueId>",
    );
  });

  it.each([
    [["--status", "closed", "--duplicate-of", "VULN-000002"]],
    [
      [
        "--status",
        "closed",
        "--disposition",
        "resolved",
        "--duplicate-of",
        "VULN-000002",
      ],
    ],
  ])("rejects --duplicate-of without the duplicate disposition (%j)", async (flags) => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000001",
      ...flags,
    ]);

    expect(status).toBe(1);
    expect(stderr).toContain("--duplicate-of requires --disposition duplicate");
  });

  it("sends the original as duplicateOf on a duplicate close", async () => {
    const request = await captureRequest([
      "update",
      "VULN-000001",
      "--status",
      "closed",
      "--disposition",
      "duplicate",
      "--duplicate-of",
      "VULN-000002",
    ]);

    expect(request.method).toBe("PATCH");
    expect(request.url).toBe("/issues/VULN-000001");
    expect(request.body).toEqual({
      status: "closed",
      closedDisposition: "duplicate",
      duplicateOf: "VULN-000002",
    });
  });

  it("prints help for `-h` on a subcommand", async () => {
    const { status, stdout } = await runIssues(["update", "-h"]);

    expect(status).toBe(0);
    expect(stdout).toContain("pensar issues — Manage security issues");
  });

  it("still requires an issue ID when help was not requested", async () => {
    const { status, stderr } = await runIssues(["get"]);

    expect(status).toBe(1);
    expect(stderr).toContain("Usage: pensar issues get <issueId>");
  });

  it("requires an issue ID to read a thread", async () => {
    const { status, stderr } = await runIssues(["comments"]);

    expect(status).toBe(1);
    expect(stderr).toContain("Usage: pensar issues comments <issueId>");
  });

  // Without this the flag is swallowed as the issue id and the request goes
  // out with an empty comment.
  it("requires --body to post a comment", async () => {
    const { status, stderr } = await runIssues(["comment", "VULN-000123"]);

    expect(status).toBe(1);
    expect(stderr).toContain("issue ID and --body are required");
  });

  it("does not mistake a flag for the issue id when posting", async () => {
    const { status, stderr } = await runIssues(["comment", "--body", "hi"]);

    expect(status).toBe(1);
    expect(stderr).toContain("issue ID and --body are required");
  });

  it("posts a comment whose body starts with a Markdown bullet", async () => {
    const request = await captureRequest([
      "comment",
      "VULN-000123",
      "--body",
      "- Patch deployed",
    ]);
    expect(request.url).toBe("/issues/VULN-000123/comments");
    expect(request.body).toEqual({ body: "- Patch deployed" });
  });

  it("documents API key comment scopes and attribution in --help", async () => {
    const { status, stdout } = await runIssues(["--help"]);

    expect(status).toBe(0);
    expect(stdout).toContain("issues:readComments");
    expect(stdout).toContain("issues:writeComments");
    expect(stdout).toContain("sentViaApi: true");
  });
});

describe("bulk update", () => {
  const RESULT = {
    dryRun: false,
    updated: [
      {
        id: "11111111-1111-4111-8111-111111111111",
        issueLabel: "VULN-000045",
        changes: [{ field: "status", from: "open", to: "closed" }],
      },
      {
        id: "22222222-2222-4222-8222-222222222222",
        issueLabel: "VULN-000046",
        changes: [],
      },
    ],
  };

  it("closes several issues as duplicates of one original in one request", async () => {
    const request = await captureRequest(
      [
        "bulk-update",
        "VULN-000045",
        "VULN-000046,VULN-000045",
        "--status",
        "closed",
        "--disposition",
        "duplicate",
        "--duplicate-of",
        "VULN-000044",
      ],
      RESULT,
    );
    expect(request.method).toBe("PATCH");
    expect(request.url).toBe("/issues");
    expect(request.body).toEqual({
      issueIds: ["VULN-000045", "VULN-000046"],
      status: "closed",
      closedDisposition: "duplicate",
      duplicateOf: "VULN-000044",
    });
    expect(request.stdout).toBe(
      "VULN-000045: status open -> closed\nVULN-000046: no change\n",
    );
  });

  it("maps --dry-run to dryRun and says nothing was written", async () => {
    const request = await captureRequest(
      ["bulk-update", "VULN-000045", "--status", "in-review", "--dry-run"],
      { ...RESULT, dryRun: true },
    );
    expect(request.body).toEqual({
      issueIds: ["VULN-000045"],
      status: "in-review",
      dryRun: true,
    });
    expect(request.stdout).toContain("Dry run: nothing written.");
  });

  it("prints the unchanged API JSON with --json", async () => {
    const request = await captureRequest(
      ["bulk-update", "VULN-000045", "--status", "closed", "--json"],
      RESULT,
    );
    expect(JSON.parse(request.stdout)).toEqual(RESULT);
  });

  it("reads ids from --ids-file - on stdin, one per line", async () => {
    const request = await captureRequest(
      ["bulk-update", "VULN-000045", "--status", "closed", "--ids-file", "-"],
      RESULT,
      200,
      "VULN-000046\n\n VULN-000045 \r\nVULN-000047\n",
    );
    expect(request.body.issueIds).toEqual([
      "VULN-000045",
      "VULN-000046",
      "VULN-000047",
    ]);
  });
});

describe("issue renames", () => {
  it("sends --name and --description to the single-issue update", async () => {
    const request = await captureRequest([
      "update",
      "VULN-000045",
      "--name",
      "IDOR on order lookup",
      "--description",
      "Any user can read any order.",
    ]);
    expect(request.url).toBe("/issues/VULN-000045");
    expect(request.body).toEqual({
      name: "IDOR on order lookup",
      description: "Any user can read any order.",
    });
  });

  it("prints the API's 403 for a non-staff rename, without a stack trace", async () => {
    const request = await captureRequest(
      ["update", "VULN-000045", "--name", "Renamed"],
      { error: "Only Pensar can change name on a finding" },
      403,
    );
    expect(request.stderr).toContain(
      "Error: API error (403): Only Pensar can change name on a finding",
    );
    expect(request.stderr).not.toContain("    at ");
  });

  it("refuses a flag where the new title should be, sending nothing", async () => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000045",
      "--name",
      "--description",
      "text",
    ]);
    expect(status).toBe(1);
    expect(stderr).toContain("--name");
  });
});

describe("staff-only commands", () => {
  const VECTOR =
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N";

  it("keeps create and every staff flag out of the main help", async () => {
    const { stdout } = await runIssues(["--help"]);
    for (const hidden of [
      "issues create",
      "--name",
      "--cvss-vector",
      "--cwe",
    ]) {
      expect(stdout).not.toContain(hidden);
    }
  });

  it("lists them under help --staff", async () => {
    const { status, stdout } = await runIssues(["help", "--staff"]);
    expect(status).toBe(0);
    for (const listed of [
      "issues create",
      "--name",
      "--cvss-vector",
      "--cwe",
    ]) {
      expect(stdout).toContain(listed);
    }
  });

  it("creates a finding with the technical fields, reading JSON files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pensar-create-"));
    try {
      const poc = join(dir, "poc.json");
      const evidence = join(dir, "evidence.json");
      writeFileSync(
        poc,
        JSON.stringify({ fileName: "poc.sh", contents: "curl" }),
      );
      writeFileSync(evidence, JSON.stringify({ status: "pending" }));
      const request = await captureRequest(
        [
          "create",
          "--name",
          "IDOR on order lookup",
          "--description",
          "Any user can read any order.",
          "--severity",
          "high",
          "--cwe",
          "CWE-639, CWE-284",
          "--start-line",
          "12",
          "--endpoint-id",
          "11111111-1111-4111-8111-111111111111",
          "--poc-file",
          poc,
          "--evidence-file",
          evidence,
          "--idempotency-key",
          "run-42/finding-1",
        ],
        { success: true, created: true, issue: {} },
        201,
      );
      expect(request.method).toBe("POST");
      expect(request.url).toBe("/issues");
      expect(request.body).toEqual({
        name: "IDOR on order lookup",
        description: "Any user can read any order.",
        severity: "high",
        cweMapping: ["CWE-639", "CWE-284"],
        startLineNumber: 12,
        endpointId: "11111111-1111-4111-8111-111111111111",
        poc: { fileName: "poc.sh", contents: "curl" },
        evidenceSteps: { status: "pending" },
        idempotencyKey: "run-42/finding-1",
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("requires a name and description to create", async () => {
    const { status, stderr } = await runIssues([
      "create",
      "--name",
      "Only a title",
    ]);
    expect(status).toBe(1);
    expect(stderr).toContain("--name and --description are required");
  });

  it("sends the technical fields on update, with CVSS as a vector", async () => {
    const request = await captureRequest([
      "update",
      "VULN-000045",
      "--cvss-vector",
      VECTOR,
      "--cwe",
      "CWE-89",
      "--location=src/orders/search.ts",
      "--end-line",
      "52",
      "--application-id",
      "22222222-2222-4222-8222-222222222222",
    ]);
    expect(request.body).toEqual({
      cvss: { vector: VECTOR },
      cweMapping: ["CWE-89"],
      location: "src/orders/search.ts",
      endLineNumber: 52,
      application: "22222222-2222-4222-8222-222222222222",
    });
  });

  it("refuses two issue IDs instead of updating only the first", async () => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000045",
      "VULN-000046",
      "--cwe",
      "CWE-79",
    ]);
    expect(status).toBe(1);
    expect(stderr).toContain('unexpected argument "VULN-000046"');
  });

  it("refuses a line number that is not a number, sending nothing", async () => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000045",
      "--start-line",
      "forty",
    ]);
    expect(status).toBe(1);
    expect(stderr).toContain("not a line number: forty");
  });
});

describe("finding reads", () => {
  const issueId = "VULN-000123";
  const evidence = {
    issueId,
    poc: { fileName: "poc.py", language: "python", contents: "print('proof')" },
    pocOutput: {
      stdout: "[REDACTED]\nproof",
      stderr: "",
      exitCode: 0,
      executedAt: "2026-10-28T00:00:00.000Z",
      truncated: true,
    },
    steps: [
      {
        title: "Authenticate",
        description: "Use [REDACTED]",
        artifactIds: ["proof"],
      },
    ],
    attackPath: [
      {
        application: { id: "app-id", name: "Acme API" },
        host: "app.acme.example",
        relationship: "entry",
        notes: "Public route",
      },
    ],
    codeSnippet: null,
    codeSnippetReason: "no_repository",
    futureEvidence: { preserved: true },
  };

  it.each([
    [
      "get",
      "",
      {
        id: issueId,
        label: issueId,
        title: "Reflected XSS",
        cwe: ["CWE-79"],
        location: null,
        startLine: null,
        endLine: null,
        application: { id: "app-id", name: "Acme API" },
        endpoint: null,
        cvss: {
          score: 0,
          vector: "CVSS:4.0/AV:N",
          metrics: { AV: "N" },
          severityOverride: {
            severity: "low",
            reason: "Reviewed",
            setBy: "reviewer",
            setAt: "2026-10-28T00:00:00.000Z",
          },
        },
        repository: null,
        futureField: { preserved: true },
      },
    ],
    ["evidence", "/evidence", evidence],
    [
      "retests",
      "/retests",
      [
        {
          id: "retest-id",
          status: "fixed",
          stillExists: false,
          confidence: "high",
          evidence: "No longer reproduced",
          recommendation: "Close",
          error: null,
        },
      ],
    ],
  ])("passes the complete %s JSON through unchanged", async (command, suffix, response) => {
    const result = await captureRequest(
      [command as string, issueId, "--json"],
      response,
    );
    expect(result.method).toBe("GET");
    expect(result.url).toBe(`/issues/${issueId}${suffix}`);
    expect(JSON.parse(result.stdout)).toEqual(response);
    expect(result.stderr).toBe("");
  });

  it("renders nested evidence, redactions and truncation without losing values", async () => {
    const { stdout } = await captureRequest(["evidence", issueId], evidence);
    expect(stdout).toContain("Poc output:");
    expect(stdout).toContain("Stdout: [REDACTED]\n  proof");
    expect(stdout).toContain("Exit code: 0");
    expect(stdout).toContain("Truncated: true");
    expect(stdout).toContain("Title: Authenticate");
    expect(stdout).toContain("Name: Acme API");
    expect(stdout).toContain("Code snippet: None");
    expect(stdout).toContain("Code snippet reason: no_repository");
    expect(stdout).toContain("Future evidence:");
  });

  it("renders issue fields and false booleans in the default output", async () => {
    const response = {
      title: "SQL injection",
      cvss: { score: 9.1, severityOverride: { reason: "Reviewed" } },
      closedAt: null,
      confirmed: false,
    };
    const { stdout } = await captureRequest(["get", issueId], response);
    expect(stdout).toContain("Title: SQL injection");
    expect(stdout).toContain("Score: 9.1");
    expect(stdout).toContain("Reason: Reviewed");
    expect(stdout).toContain("Closed at: None");
    expect(stdout).toContain("Confirmed: false");
  });

  it("renders a code snippet at its recorded commit", async () => {
    const response = {
      ...evidence,
      codeSnippet: {
        repositoryId: "repo-id",
        path: "src/db/query.ts",
        startLine: 140,
        endLine: 146,
        commit: "abc123",
        content: "query(input);",
        truncated: false,
      },
      codeSnippetReason: null,
    };
    const { stdout } = await captureRequest(["evidence", issueId], response);
    expect(stdout).toContain("Commit: abc123");
    expect(stdout).toContain("Path: src/db/query.ts");
    expect(stdout).toContain("Start line: 140");
    expect(stdout).toContain("End line: 146");
    expect(stdout).toContain("Content: query(input);");
    expect(stdout).toContain("Truncated: false");
  });

  it("preserves absent evidence as null in JSON output", async () => {
    const response = {
      issueId,
      poc: null,
      pocOutput: null,
      steps: null,
      artifacts: null,
      evidenceStatus: null,
      attackPath: null,
      codeSnippet: null,
      codeSnippetReason: "no_repository",
    };
    const { stdout } = await captureRequest(
      ["evidence", issueId, "--json"],
      response,
    );
    expect(JSON.parse(stdout)).toEqual(response);
  });

  it("renders an empty retest history", async () => {
    const { stdout } = await captureRequest(["retests", issueId], []);
    expect(stdout.trim()).toBe("None");
  });

  it.each([
    "get",
    "evidence",
    "retests",
  ])("rejects missing IDs and flags as IDs for %s", async (command) => {
    for (const args of [[command], [command, "--json"]]) {
      const result = await runIssues(args);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(
        `Usage: pensar issues ${command} <issueId> [--json]`,
      );
    }
  });

  it.each([
    403, 404,
  ])("surfaces an API %s without printing a partial result", async (status) => {
    const { stdout, stderr } = await captureRequest(
      ["evidence", issueId, "--json"],
      { error: "Issue unavailable" },
      status,
    );
    expect(stdout).toBe("");
    expect(stderr).toContain(`API error (${status}): Issue unavailable`);
  });
});

describe("linking issues to an application", () => {
  const APP = "33333333-3333-4333-8333-333333333333";
  const OTHER_APP = "44444444-4444-4444-8444-444444444444";

  it("documents --application on update and bulk-update", async () => {
    const { stdout } = await runIssues(["--help"]);
    expect(stdout).toMatch(/Update options:[\s\S]*--application <id>/);
    expect(stdout).toMatch(/Bulk-update options:[\s\S]*--application <id>/);
  });

  it("sends --application as application on a single update", async () => {
    const request = await captureRequest([
      "update",
      "VULN-000045",
      "--application",
      APP,
    ]);
    expect(request.method).toBe("PATCH");
    expect(request.url).toBe("/issues/VULN-000045");
    expect(request.body).toEqual({ application: APP });
  });

  it("sends --application on bulk-update without a status", async () => {
    const request = await captureRequest(
      ["bulk-update", "VULN-000045", "VULN-000046", "--application", APP],
      { dryRun: false, updated: [] },
    );
    expect(request.body).toEqual({
      issueIds: ["VULN-000045", "VULN-000046"],
      application: APP,
    });
  });

  it("sends a status and an application together on bulk-update", async () => {
    const request = await captureRequest(
      [
        "bulk-update",
        "VULN-000045",
        "--status",
        "in-review",
        "--application",
        APP,
      ],
      { dryRun: false, updated: [] },
    );
    expect(request.body).toEqual({
      issueIds: ["VULN-000045"],
      status: "in-review",
      application: APP,
    });
  });

  it("requires a status or an application on bulk-update, sending nothing", async () => {
    const { status, stderr } = await runIssues(["bulk-update", "VULN-000045"]);
    expect(status).toBe(1);
    expect(stderr).toContain("--status or --application");
  });

  it("refuses --application together with a different --application-id", async () => {
    const { status, stderr } = await runIssues([
      "update",
      "VULN-000045",
      "--application",
      APP,
      "--application-id",
      OTHER_APP,
    ]);
    expect(status).toBe(1);
    expect(stderr).toContain("--application or --application-id, not both");
  });

  it.each([
    ["archived", "application is archived or not available"],
    ["outside the workspace", "application not found in this workspace"],
    ["not accessible", "you do not have access to this application"],
  ])("shows the server's detail when the application is %s", async (_, detail) => {
    const request = await captureRequest(
      ["update", "VULN-000045", "--application", APP],
      { error: "not_found", detail },
      404,
    );
    expect(request.stderr).toContain(`API error (404): not_found: ${detail}`);
  });
});
