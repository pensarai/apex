import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { judgeFinding } from "../../findings/judge";
import { createAgentFromConfig } from "../../harness/agentRunner";
import { inProcessSubagentSpawner } from "../../harness/subagentSpawner";
import type { SessionInfo } from "../../session";
import { LocalBackends } from "../../tools/backends";
import type { FindingJudgeInput } from "./types";

vi.mock("../../harness/agentRunner", { spy: true });

// A synthetic admin export: exposed, or patched to require a session. The
// worker's narrative, PoC and the judge's scripted answer are identical in both.
const LEAK =
  '{"export":"synthetic-tenant-7f3a","rows":[{"email":"a@example.test"}]}';
const DENIED = '{"error":"forbidden: session required"}';
const NARRATIVE_EVIDENCE = "The worker reported that the export exposed rows.";

let server: Server;
let target: string;
let patched = false;
let rootPath: string;

beforeEach(async () => {
  patched = false;
  rootPath = mkdtempSync(join(tmpdir(), "apex-judge-grounding-"));
  mkdirSync(join(rootPath, "pocs"), { recursive: true });
  server = createServer((req, res) => {
    const exposed = req.url === "/api/admin/export" && !patched;
    res.writeHead(exposed ? 200 : 403, {
      "content-type": "application/json",
      ...(exposed
        ? {
            "access-control-allow-origin": "*",
            "x-test-header": "synthetic  header value",
          }
        : {}),
    });
    res.end(exposed ? LEAK : DENIED);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterEach(async () => {
  const factory = vi.mocked(createAgentFromConfig);
  await Promise.all(
    factory.mock.results.map((result) =>
      result.type === "return" ? result.value.drained : undefined,
    ),
  );
  factory.mockClear();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  rmSync(rootPath, { recursive: true, force: true });
});

function session(): SessionInfo {
  return {
    id: "judge-grounding",
    name: "judge-grounding",
    rootPath,
    pocsPath: join(rootPath, "pocs"),
    findingsPath: join(rootPath, "findings"),
    logsPath: join(rootPath, "logs"),
    targets: [target],
    config: {},
  } as unknown as SessionInfo;
}

function input(): FindingJudgeInput {
  const endpoint = `${target}/api/admin/export`;
  return {
    pocScript: `curl -s ${endpoint}`,
    pocType: "bash",
    pocPath: "pocs/poc_admin_export.sh",
    target,
    pocOutput: { stdout: "", stderr: "", exitCode: 0 },
    claim: {
      title: "Unauthenticated admin export",
      description: "The admin export returns tenant data without a session.",
      impact: "Anyone can read every tenant's user emails.",
      evidence: NARRATIVE_EVIDENCE,
      endpoint,
      vulnerabilityClass: "broken-access-control",
    },
  };
}

function toolCall(id: string, toolName: string, args: object) {
  return {
    type: "tool-call" as const,
    toolCallId: id,
    toolName,
    input: JSON.stringify({ toolCallDescription: id, ...args }),
  };
}

const answer = {
  valid: true,
  findingType: "vulnerability",
  confidence: 0.9,
  reasoning: "The export returned tenant rows without a session.",
  concerns: [],
  verificationSteps: ["Requested the export without credentials."],
  toolEvidence: ["The export response."],
  impactAssessment: {
    status: "demonstrated",
    effect: "An anonymous caller read tenant user emails.",
    prerequisites: [],
  },
  reproducedPoc: true,
  webResearchUsed: false,
  limitations: [],
};

/** A judge that requests the export, then answers as scripted regardless of what came back. */
function scriptedJudge(
  response: (toolOutput: string) => object,
  probes: ReturnType<typeof toolCall>[],
) {
  let call = 0;
  const model = new MockLanguageModelV3({
    doStream: async ({ prompt }) => {
      call++;
      const toolOutput = JSON.stringify(
        prompt
          .filter((message) => message.role === "tool")
          .flatMap((message) => message.content),
      );
      const chunk =
        probes[call - 1] ??
        toolCall("answer", "response", { result: response(toolOutput) });
      const chunks: LanguageModelV3StreamPart[] = [
        chunk,
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage: {
            inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
            outputTokens: { total: 1, text: 1, reasoning: 0 },
          },
        },
      ];
      return { stream: simulateReadableStream({ chunks }) };
    },
  });
  return {
    specificationVersion: "v3" as const,
    wrapStream: ({
      params,
    }: {
      params: Parameters<typeof model.doStream>[0];
    }) => model.doStream(params),
  };
}

function exportProbe() {
  return toolCall("request-export", "http_request", {
    url: `${target}/api/admin/export`,
    method: "GET",
  });
}

function judge(
  response: (toolOutput: string) => object,
  finding = input(),
  probes = [exportProbe()],
  backends?: Parameters<typeof judgeFinding>[1]["backends"],
) {
  return judgeFinding(finding, {
    model: "claude-haiku-4-5",
    session: session(),
    target,
    toolProtocol: "direct",
    backends,
    languageModelMiddleware: scriptedJudge(response, probes),
  } as Parameters<typeof judgeFinding>[1]);
}

const confirmLeak = () => ({
  ...answer,
  decision: "confirmed",
  observation: LEAK,
  evidenceIds: ["request-export"],
  unavailableReason: "none",
});

describe("finding judge grounds its decision in its own tool output", () => {
  it("confirms the exposed route from the response the verifier received", async () => {
    const result = await judge(confirmLeak);

    expect(result).toMatchObject({
      decision: "confirmed",
      observation: LEAK,
    });
  });

  it("does not confirm the patched twin on the identical narrative and answer", async () => {
    patched = true;

    const result = await judge(confirmLeak);

    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "observation-not-independent",
    });
    expect(result.observation).toBeUndefined();
  });

  it.each([
    "application/json",
    "content-type: application/json",
  ])("does not confirm the patched twin from transport header quote %s", async (observation) => {
    patched = true;
    const result = await judge((toolOutput) => {
      expect(toolOutput).toContain("application/json");
      return { ...confirmLeak(), observation };
    });
    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "observation-not-independent",
    });
  });

  it.each([
    "access-control-allow-origin: *",
    "Access-Control-Allow-Origin: *",
  ])("confirms a CORS claim with the full response header %s", async (observation) => {
    const finding = input();
    finding.claim.title = "Wildcard CORS response header";
    finding.claim.description = "The response allows all origins.";
    finding.claim.evidence = observation;
    const result = await judge((toolOutput) => {
      expect(toolOutput).toContain("access-control-allow-origin");
      return { ...confirmLeak(), observation };
    }, finding);
    expect(result).toMatchObject({ decision: "confirmed", observation });
  });

  it.each([
    "synthetic  header value",
    "x-test-header: synthetic header value",
    "x-test-header: synthetic  header",
    "x-test-header: synthetic  header value\nother-header: value",
  ])("does not ground a header quote that is not one exact line: %s", async (observation) => {
    const result = await judge((toolOutput) => {
      expect(toolOutput).toContain("synthetic  header value");
      return { ...confirmLeak(), observation };
    });
    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "observation-not-independent",
    });
  });

  it("confirms when its own target response matches submitted output", async () => {
    const finding = input();
    finding.pocOutput.stdout = LEAK;
    finding.pocOutput.stderr = LEAK;
    finding.claim.evidence = LEAK;
    const result = await judge(confirmLeak, finding);
    expect(result).toMatchObject({
      decision: "confirmed",
      observation: LEAK,
    });
  });

  it.each([
    ["read_file", "target", "confirmed"],
    ["grep", "target", "confirmed"],
    ["read_file", "session", "inconclusive"],
    ["grep", "session", "inconclusive"],
  ])("grounds %s of a %s file as %s", async (tool, source, decision) => {
    const targetRoot = mkdtempSync(join(tmpdir(), "apex-judge-target-"));
    try {
      const path = join(
        source === "target" ? targetRoot : rootPath,
        "app.conf",
      );
      const observation = "allow_anonymous_exports = true";
      writeFileSync(path, `${observation}\n`);
      const args =
        tool === "read_file"
          ? { path }
          : { directory: path, pattern: "exports" };
      const result = await judge(
        (toolOutput) => {
          expect(toolOutput).toContain(observation);
          return {
            ...confirmLeak(),
            observation,
            evidenceIds: ["config-read"],
          };
        },
        input(),
        [toolCall("config-read", tool, args)],
      );
      expect(result).toMatchObject(
        decision === "confirmed"
          ? { decision, observation }
          : { decision, unavailableReason: "observation-not-independent" },
      );
    } finally {
      rmSync(targetRoot, { recursive: true, force: true });
    }
  });

  it.each([
    [
      "two echo lines",
      "bash pocs/poc_admin_export.sh",
      "echo synthetic\necho export",
    ],
    [
      "interpolated echo",
      "bash pocs/poc_admin_export.sh",
      'echo "synthetic-${tenant}"',
    ],
    ["saved output", "cat pocs/poc_admin_export.output.json", "echo synthetic"],
  ])("does not confirm the patched twin from %s", async (_case, command, pocScript) => {
    patched = true;
    const backends = LocalBackends({
      session: session(),
      agentCwd: rootPath,
      subagentSpawner: inProcessSubagentSpawner,
    });
    backends.command = {
      async *run(actualCommand) {
        expect(actualCommand).toBe(command);
        yield { type: "stdout", seq: 0, bytes: LEAK };
        yield { type: "end", exitCode: 0, timedOut: false };
      },
    };
    const result = await judge(
      (toolOutput) => {
        expect(toolOutput).toContain("forbidden: session required");
        expect(toolOutput).toContain("synthetic-tenant-7f3a");
        return { ...confirmLeak(), evidenceIds: ["command-output"] };
      },
      { ...input(), pocScript },
      [
        exportProbe(),
        toolCall("command-output", "execute_command", { command }),
      ],
      backends,
    );

    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "observation-not-independent",
    });
  });

  it("does not contradict a claim based on unobserved PoC source", async () => {
    const finding = input();
    const result = await judge(
      () => ({
        ...answer,
        valid: false,
        findingType: "expected-behavior",
        decision: "contradicted",
        observation: finding.pocScript,
        unavailableReason: "none",
        evidenceIds: ["unrecorded"],
      }),
      finding,
      [],
    );

    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "observation-not-independent",
    });
  });

  it("records the patched twin as contradicted when the verifier quotes the refusal", async () => {
    patched = true;

    const result = await judge((toolOutput) => {
      expect(toolOutput).toContain("forbidden: session required");
      return {
        ...answer,
        valid: false,
        findingType: "expected-behavior",
        decision: "contradicted",
        observation: DENIED,
        evidenceIds: ["request-export"],
        unavailableReason: "none",
      };
    });

    expect(result).toMatchObject({
      decision: "contradicted",
      observation: DENIED,
    });
  });

  it.each([
    "authentication-lost",
    "control-absent",
  ])("keeps a judge-reported %s inconclusive", async (unavailableReason) => {
    const result = await judge(() => ({
      ...answer,
      valid: false,
      decision: "inconclusive",
      observation: "",
      evidenceIds: [],
      unavailableReason,
    }));

    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason,
    });
  });
});
