import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { format } from "node:util";
import { describe, expect, it, vi } from "vitest";
import { config } from "../core/config";
import { REFINE_PATCH_COMMAND } from "./refine-patch";
import { runRemediationsCommand } from "./remediations";

const ISSUE = "VULN-000123";
const REMEDIATION_ID = "44444444-4444-4444-8444-444444444444";
const PATCH = "diff --git a/app.ts b/app.ts\n--- a/app.ts\n+++ b/app.ts\n";

// Cases run through this exit before any API call unless apiUrl is supplied, so they stay offline.
async function runRemediations(
  args: string[],
  options: { apiUrl?: string; stdin?: string } = {},
) {
  let stdout = "";
  let stderr = "";
  const log = vi.spyOn(console, "log").mockImplementation((...parts) => {
    stdout += `${format(...parts)}\n`;
  });
  const error = vi.spyOn(console, "error").mockImplementation((...parts) => {
    stderr += `${format(...parts)}\n`;
  });
  const getConfig = vi.spyOn(config, "get").mockImplementation(async () => {
    if (!options.apiUrl) throw new Error("Unexpected API request");
    return { responsibleUseAccepted: false, pensarAPIKey: "test-key" };
  });
  const previousExitCode = process.exitCode;
  process.exitCode = undefined;
  if (options.apiUrl) vi.stubEnv("PENSAR_API_URL", options.apiUrl);
  try {
    const stdin = Readable.from([Buffer.from(options.stdin ?? "", "utf8")]);
    await runRemediationsCommand(args, stdin);
    return {
      status: Number(process.exitCode ?? 0),
      stdout,
      stderr,
    };
  } finally {
    process.exitCode = previousExitCode;
    vi.unstubAllEnvs();
    getConfig.mockRestore();
    error.mockRestore();
    log.mockRestore();
  }
}

// Runs the CLI against a local stand-in for the Console API and returns the one request it sent.
async function captureRequest(args: string[], stdin = "", statusCode = 200) {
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
      res.end(
        JSON.stringify(
          statusCode < 400 ? { id: REMEDIATION_ID } : { error: "Conflict" },
        ),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("no port");
  }
  let stdout = "";
  let stderr = "";
  try {
    const result = await runRemediations(args, {
      apiUrl: `http://127.0.0.1:${address.port}`,
      stdin,
    });
    stdout = result.stdout;
    stderr = result.stderr;
    expect(result.status).toBe(statusCode < 400 ? 0 : 1);
  } finally {
    server.close();
  }
  if (!request) throw new Error("CLI sent no request");
  return { ...request, stdout, stderr };
}

describe("pensar remediations CLI", () => {
  it.each([
    [["list", ISSUE], "GET", `/issues/${ISSUE}/remediations`],
    [["request", ISSUE], "POST", `/issues/${ISSUE}/remediations`],
    [["handoff", ISSUE], "GET", `/issues/${ISSUE}/handoff`],
    [
      ["handoff", ISSUE, "--remediation-id", REMEDIATION_ID],
      "GET",
      `/issues/${ISSUE}/handoff?remediationId=${REMEDIATION_ID}`,
    ],
    [["get", REMEDIATION_ID], "GET", `/remediations/${REMEDIATION_ID}`],
    [["get", "--issue", ISSUE], "GET", `/issues/${ISSUE}/remediations/current`],
  ])("%j sends %s %s", async (args, method, url) => {
    const request = await captureRequest(args);
    expect(request.method).toBe(method);
    expect(request.url).toBe(url);
    expect(JSON.parse(request.stdout)).toEqual({ id: REMEDIATION_ID });
  });

  it("refines a version with the patch read from a file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pensar-patch-"));
    const file = join(dir, "fix.patch");
    writeFileSync(file, PATCH);
    try {
      const request = await captureRequest([
        "refine",
        REMEDIATION_ID,
        "--patch-file",
        file,
      ]);
      expect(request.method).toBe("POST");
      expect(request.url).toBe(`/remediations/${REMEDIATION_ID}/refinements`);
      expect(request.body).toEqual({ patch: PATCH });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refines a version with the patch read from stdin", async () => {
    const request = await captureRequest(
      ["refine", REMEDIATION_ID, "--patch-file", "-"],
      PATCH,
    );
    expect(request.body).toEqual({ patch: PATCH });
  });

  it("fails when the version is no longer current", async () => {
    const { stderr } = await captureRequest(
      ["refine", REMEDIATION_ID, "--patch-file", "-"],
      PATCH,
      409,
    );
    expect(stderr).toContain("API error (409)");
  });

  it.each([
    [["list"], "issue ID is required"],
    [["request"], "issue ID is required"],
    [["handoff"], "issue ID is required"],
    [["get"], "not both"],
    [["get", REMEDIATION_ID, "--issue", ISSUE], "not both"],
    [["refine", REMEDIATION_ID], "--patch-file are required"],
  ])("rejects %j before calling the API", async (args, message) => {
    const { status, stderr } = await runRemediations(args);
    expect(status).toBe(1);
    expect(stderr).toContain(message);
  });

  it.each([
    [["request", ISSUE, "VULN-000124"], 'unexpected argument "VULN-000124"'],
    [["list", ISSUE, "--issue", ISSUE], "unknown option --issue"],
    [
      [
        "refine",
        REMEDIATION_ID,
        "--patch-file",
        "a.patch",
        "--patch-file",
        "b.patch",
      ],
      "--patch-file is given more than once",
    ],
    [["refine", REMEDIATION_ID, "--patch-file="], "--patch-file needs a value"],
    [["handoff", ISSUE, "--remediation-id="], "--remediation-id needs a value"],
    [["handoff", ISSUE, "--remediation-id"], "--remediation-id needs a value"],
    [["get", "--issue"], "--issue needs a value"],
  ])("refuses %j, naming the offending flag or argument", async (args, message) => {
    const { status, stderr } = await runRemediations(args);
    expect(status).toBe(1);
    expect(stderr).toContain(`Error: ${message}`);
    expect(stderr).toContain("Usage: pensar remediations");
  });

  it("refuses a patch that is not UTF-8 instead of re-encoding it, sending nothing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pensar-patch-"));
    const file = join(dir, "latin1.patch");
    writeFileSync(
      file,
      Buffer.concat([
        Buffer.from(`${PATCH}@@ -1 +1 @@\n-cafe\n+caf`),
        Buffer.from([0xe9, 0x0a]),
      ]),
    );
    try {
      const { status, stderr } = await runRemediations([
        "refine",
        REMEDIATION_ID,
        "--patch-file",
        file,
      ]);
      expect(status).toBe(1);
      expect(stderr).toContain(`${file} is not valid UTF-8`);
      expect(stderr).toContain("UTF-8 text patches");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it.each([
    ["non-ASCII text", `${PATCH}@@ -1 +1 @@\n-cafe\n+café\n`],
    ["a byte order mark", `${PATCH}@@ -1 +1 @@\n-\uFEFFa\n+\uFEFFb\n`],
    ["a leading byte order mark", `\uFEFF${PATCH}`],
  ])("sends a UTF-8 patch with %s unchanged", async (_, patch) => {
    const request = await captureRequest(
      ["refine", REMEDIATION_ID, "--patch-file", "-"],
      patch,
    );
    expect(request.body).toEqual({ patch });
  });

  it("refuses an empty patch", async () => {
    const result = await runRemediations(
      ["refine", REMEDIATION_ID, "--patch-file", "-"],
      { stdin: "\n" },
    );
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("the patch is empty");
  });

  it("prints help for `refine --help` instead of treating it as an id", async () => {
    const { status, stdout, stderr } = await runRemediations([
      "refine",
      "--help",
    ]);
    expect(status).toBe(0);
    expect(stdout).toContain("pensar remediations — Read, request and refine");
    expect(stderr).toBe("");
  });

  it("gives the same refine workflow as the docs: stage every file, then diff the index", async () => {
    const docs = readFileSync(
      join(import.meta.dirname, "../../fern/docs/cli/remediations.mdx"),
      "utf8",
    );
    const { stdout } = await runRemediations(["--help"]);
    for (const text of [stdout, docs]) {
      expect(text).toContain("git add ");
      expect(text).toContain(REFINE_PATCH_COMMAND);
      expect(text).toContain("new ones included");
      // Every git diff they give is the shared command; the only other mention warns off a plain one.
      const diffs = (text.match(/git (?:-c \S+ )?diff[^\n`|\\]*/g) ?? []).map(
        (d) => d.trim(),
      );
      expect(
        diffs.filter((d) => d !== "git diff" && d !== REFINE_PATCH_COMMAND),
      ).toEqual([]);
    }
  });

  it("keeps linking and retesting out of the docs' refine step", () => {
    const docs = readFileSync(
      join(import.meta.dirname, "../../fern/docs/cli/remediations.mdx"),
      "utf8",
    );
    const blocks = docs.match(/```bash\n[\s\S]*?```/g) ?? [];
    const refine = blocks.filter((b) =>
      b.includes('pensar remediations refine "$'),
    );
    expect(refine).toHaveLength(1);
    // A retest naming a version records it as applied, so it waits for the deploy.
    expect(refine[0]).not.toContain("pensar issues retest");
    expect(refine[0]).not.toContain("pensar issues link-pr");
  });

  it("refuses a blank --remediation-id on handoff instead of handing off the current version", async () => {
    const { status, stderr } = await runRemediations([
      "handoff",
      ISSUE,
      "--remediation-id",
      " ",
    ]);
    expect(status).toBe(1);
    expect(stderr).toContain("remediationId is empty");
  });

  it("fails on an unknown subcommand", async () => {
    const { status, stderr } = await runRemediations(["apply", ISSUE]);
    expect(status).toBe(1);
    expect(stderr).toContain('unknown subcommand "apply"');
  });
});
