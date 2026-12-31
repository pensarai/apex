import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, posix } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { scoreFindingWithCVSS } from "../../lib/cvss/scorer";
import { getResultSummary } from "../../tui/components/shared/result-registry";
import { CredentialManager } from "../credentials";
import { AgentEventBus, type AgentEventMap } from "../eventBus";
import {
  type NormalizedFindingJudgeResult as FindingJudgeResult,
  judgeFinding,
} from "../findings/judge";
import { FindingsRegistry } from "../findings/registry";
import {
  childDeadlineResult,
  inProcessSubagentSpawner,
} from "../harness/subagentSpawner";
import type { Finding } from "../harness/types";
import { setLogSink } from "../logger/structured";
import { buildPentestReport, renderJson, renderMarkdown } from "../report";
import { LocalBackends } from "./backends/local";
import * as artifactBackends from "./backends/resolve";
import type { CommandEvent, ToolBackends } from "./backends/types";
import { BackgroundJobs } from "./backgroundJobs";
import {
  documentVulnerability,
  pocPortabilityErrors,
  validatePocPortability,
} from "./documentFinding";
import { executeCommand } from "./executeCommand";
import { recordObservedRequests } from "./observedHosts";
import { PerCommandShell } from "./perCommandShell";
import { resolverSessionFromCtx } from "./scopeGuard";
import type { ScriptSyntaxResult } from "./scriptSyntaxCheck";

vi.mock("@opentui/core", () => ({
  StyledText: class StyledText {},
}));
vi.mock("../../tui/components/shared/syntax-highlight", () => ({
  highlightCode: () => null,
}));

vi.mock("node:path", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:path")>();
  return {
    ...actual,
    join: (...parts: string[]) =>
      parts[0]?.startsWith("/workspace/repo/.pensar") ||
      parts[0]?.includes("/remote-")
        ? actual.win32.join(...parts)
        : actual.join(...parts),
  };
});

vi.mock("../findings/judge", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../findings/judge")>();
  return {
    ...actual,
    judgeFinding: vi.fn(),
  };
});

// The judge runs as a spawned finding-judge agent; its result is what
// `judgeFinding` is mocked to return, and a rejection is an agent failure.
vi.mock("../harness/agentRunner", () => ({
  createAgentFromConfig: (
    _config: unknown,
    input: { finding: Parameters<typeof judgeFinding>[0] },
    options: Parameters<typeof judgeFinding>[1],
  ) => ({
    drained: Promise.resolve(),
    consume: () => judgeFinding(input.finding, options),
  }),
}));

vi.mock("../../lib/cvss/scorer", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/cvss/scorer")>();
  return {
    ...actual,
    scoreFindingWithCVSS: vi.fn().mockResolvedValue({
      score: 7.1,
      severity: "HIGH",
      vectorString:
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
      metrics: {
        AV: "N",
        AC: "L",
        AT: "N",
        PR: "N",
        UI: "N",
        VC: "H",
        VI: "N",
        VA: "N",
        SC: "N",
        SI: "N",
        SA: "N",
        E: "A",
      },
      scoreType: "CVSS-BT",
      reasoning: "Mock CVSS result.",
      cwes: [],
    }),
  };
});

const mockedJudgeFinding = vi.mocked(judgeFinding);
const mockedScoreFindingWithCVSS = vi.mocked(scoreFindingWithCVSS);

type DocumentToolResult = {
  success: boolean;
  filepath?: string;
  error?: string;
  judgeRejected?: boolean;
  judgeReasoning?: string;
  judgeConfidence?: number;
  judgeConcerns?: string[];
  finding?: {
    credentialIds?: string[];
    targetId?: string;
    judge: {
      confidence: number;
      concerns: string[];
      error?: { message: string };
    };
  };
};

type CandidateFields = {
  decision?: string;
  verificationInconclusive?: boolean;
  unavailableReason?: string;
  candidateId?: string;
  pocPath?: string;
  duplicate?: boolean;
  matchedFinding?: string;
  message?: string;
  judgeObservation?: string;
};

function findingFiles(rootPath: string): string[] {
  return readdirSync(join(rootPath, "findings")).filter((name) =>
    name.endsWith(".json"),
  );
}

function readCandidateFile(rootPath: string, candidateId: string) {
  return JSON.parse(
    readFileSync(join(rootPath, "candidates", `${candidateId}.json`), "utf8"),
  ) as {
    status: string;
    title: string;
    findingId?: string;
    pocPath?: string;
    attempts: {
      decision: string;
      unavailableReason?: string;
      writeId?: string;
    }[];
  };
}

function makeDocumentInput() {
  return {
    title: "Exposed Admin Data",
    description: "Admin data is exposed without authorization.",
    impact: "An attacker can read sensitive admin data.",
    evidence: "PoC output showed admin data.",
    materiality: {
      exploitPath: "Unauthenticated request to /admin returns sensitive data.",
      securityImpact: "An attacker can read non-public admin data.",
      affectedAssetOrAbusePath: "Non-public admin data exposure.",
      falsePositiveRationale:
        "The endpoint is not intentionally public and the PoC reads real non-public data.",
    },
    endpoint: "https://example.com/admin",
    remediation: "Require authorization before returning admin data.",
    vulnerabilityClass: "missing-authentication",
    toolCallDescription: "Documenting exposed admin data",
    pocName: "admin_data",
    pocType: "bash" as const,
    pocContent: 'echo "admin data leaked"\nexit 0',
    pocDescription: "Requests the admin endpoint and prints leaked data.",
    credentialIds: [] as string[],
  };
}

// PoC execution now runs through `ctx.backends.command` (LocalBackends when
// unsandboxed), which requires a real commandShell — created per context
// and disposed in the module-level afterEach below.
const createdShells: PerCommandShell[] = [];

function makeToolContext(rootPath: string) {
  const pocsPath = join(rootPath, "pocs");
  const findingsPath = join(rootPath, "findings");
  const logsPath = join(rootPath, "logs");
  mkdirSync(pocsPath, { recursive: true });
  mkdirSync(findingsPath, { recursive: true });
  mkdirSync(logsPath, { recursive: true });

  const commandShell = new PerCommandShell({ cwd: rootPath });
  createdShells.push(commandShell);

  return {
    session: {
      id: "test-session",
      rootPath,
      pocsPath,
      findingsPath,
      logsPath,
      targets: ["https://example.com"],
      config: {},
    },
    agentCwd: rootPath,
    model: "test-model",
    target: "https://example.com",
    subagentSpawner: inProcessSubagentSpawner,
    commandShell,
  } as unknown as Parameters<typeof documentVulnerability>[0];
}

afterEach(() => {
  while (createdShells.length > 0) {
    createdShells.pop()?.dispose();
  }
});

describe("documentVulnerability judge handling", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  it("requires structured attack paths for multi-member findings", () => {
    const tool = documentVulnerability(makeToolContext(rootPath));

    expect(tool.description).toContain(
      "Set attackPath for findings that span several System members",
    );
  });

  it("tells the caller to list exactly the credentials the POC used", () => {
    const tool = documentVulnerability(makeToolContext(rootPath));
    const schema = tool.inputSchema as unknown as {
      shape: { credentialIds: { description?: string } };
    };

    expect(schema.shape.credentialIds.description).toContain(
      "every identity the successful POC authenticated as",
    );
    expect(schema.shape.credentialIds.description).toContain("unauthenticated");
  });

  it("blocks a financial-mutation PoC before executing it", async () => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      {
        ...makeDocumentInput(),
        pocName: "large_payout",
        pocContent:
          `curl -X POST https://example.com/api/v2/payout-links ` +
          `-H 'Content-Type: application/json' ` +
          `-d '{"amount":99999999,"funding_source":"ach"}'`,
      },
      {
        toolCallId: "test",
        messages: [],
      },
    )) as DocumentToolResult;

    expect(result.success).toBe(false);
    expect(result.error).toContain("Destructive action blocked");
    expect(existsSync(join(ctx.session.pocsPath, "poc_large_payout.sh"))).toBe(
      false,
    );
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });

  it("blocks an out-of-scope PoC before executing it", async () => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      {
        ...makeDocumentInput(),
        pocName: "external_target",
        pocType: "python",
        pocContent:
          'import requests\nrequests.get("https://outside.example.net/admin")',
      },
      {
        toolCallId: "test",
        messages: [],
      },
    )) as DocumentToolResult;

    expect(result.success).toBe(false);
    expect(result.error).toContain("Scope violation");
    expect(
      existsSync(join(ctx.session.pocsPath, "poc_external_target.py")),
    ).toBe(false);
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });

  it.each([
    [
      "bash",
      'TARGET="${TARGET:-https://example.com}"\nHOST=example.com\ncurl -s "https://$HOST/api/users"\ncurl -s "${TARGET}/api/users"',
    ],
    [
      "python",
      'import requests\ntarget_host = "example.com"\nrequests.get(f"https://{target_host}/api/users")',
    ],
  ] as const)("accepts a %s PoC whose host variable is assigned the target", async (pocType, pocContent) => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      {
        ...makeDocumentInput(),
        pocName: `templated_${pocType}`,
        pocType,
        pocContent,
      },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result.error ?? "").not.toContain("Scope violation");
  });

  it("accepts a PoC that calls a host the target's page was seen calling", async () => {
    const ctx = makeToolContext(rootPath);
    ctx.session.config = {
      scopeConstraints: { allowObservedHosts: true },
    };
    const input = {
      ...makeDocumentInput(),
      pocName: "companion_api",
      pocType: "python" as const,
      pocContent:
        'import requests\nrequests.get("https://api.example.org/v1/rows")',
    };
    const options = { toolCallId: "test", messages: [] };
    const tool = documentVulnerability(ctx);

    const before = (await tool.execute?.(input, options)) as DocumentToolResult;
    expect(before.error).toContain("Scope violation");

    recordObservedRequests(
      [
        {
          url: "https://api.example.org/v1/rows",
          pageUrl: "https://example.com/dashboard",
        },
      ],
      ctx,
      resolverSessionFromCtx(ctx),
    );
    const after = (await tool.execute?.(input, options)) as DocumentToolResult;
    expect(after.error ?? "").not.toContain("Scope violation");
  });

  it("accepts a script PoC whose payload URL is a query-string value", async () => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      {
        ...makeDocumentInput(),
        pocName: "open_redirect_query",
        pocType: "python",
        pocContent:
          'import requests\nrequests.get("https://example.com/login?lang=en&next=https://attacker.example.org/")',
      },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result.error ?? "").not.toContain("Scope violation");
  });

  it("tells the agent how to send payload URLs when a PoC is out of scope", async () => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      {
        ...makeDocumentInput(),
        pocName: "ssrf_python_payload",
        pocType: "python",
        pocContent:
          'import requests\nrequests.post("https://example.com/hooks", json={"url": "http://169.254.169.254/"})',
      },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult & { message?: string };

    expect(result.success).toBe(false);
    expect(result.error).toContain('Scope violation: "169.254.169.254"');
    expect(result.message).toContain('use pocType "http"');
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });

  it("runs an HTTP PoC that sends an internal URL as data, and stores it as a bash script", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    let received = "";
    const server = createServer((req, res) => {
      req.on("data", (chunk) => {
        received += chunk;
      });
      req.on("end", () => res.end("ami-id: ami-0abc"));
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      const ctx = makeToolContext(rootPath);
      ctx.target = origin;
      ctx.session.targets = [origin];
      const tool = documentVulnerability(ctx);
      const body = '{"url": "http://169.254.169.254/latest/meta-data/"}';
      const { pocContent: _, ...input } = makeDocumentInput();
      const result = (await tool.execute?.(
        {
          ...input,
          endpoint: `${origin}/hooks`,
          pocName: "ssrf_metadata",
          pocType: "http",
          pocRequests: [
            {
              method: "POST",
              url: `${origin}/hooks`,
              headers: { "Content-Type": "application/json" },
              body,
              expectStatus: 200,
              expectBodyContains: "ami-id",
            },
          ],
        },
        { toolCallId: "test", messages: [] },
      )) as DocumentToolResult;

      expect(result.success).toBe(true);
      expect(received).toBe(body);
      const stored = readFileSync(
        join(ctx.session.pocsPath, "poc_ssrf_metadata.sh"),
        "utf8",
      );
      expect(stored).toContain("169.254.169.254");
      expect(mockedJudgeFinding.mock.calls[0][0]).toMatchObject({
        pocType: "bash",
        pocScript: expect.stringContaining("--url"),
      });
    } finally {
      server.close();
    }
  });

  it("rejects an HTTP PoC that requests a host outside scope before running it", async () => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const { pocContent: _, ...input } = makeDocumentInput();
    const result = (await tool.execute?.(
      {
        ...input,
        pocName: "ssrf_direct",
        pocType: "http",
        pocRequests: [
          {
            method: "GET",
            url: "http://169.254.169.254/latest/meta-data/",
            expectStatus: 200,
          },
        ],
      },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult & { message?: string };

    expect(result.success).toBe(false);
    expect(result.error).toContain('Scope violation: "169.254.169.254"');
    expect(result.message).not.toContain('use pocType "http"');
    expect(existsSync(join(ctx.session.pocsPath, "poc_ssrf_direct.sh"))).toBe(
      false,
    );
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });

  it("rejects a script PoC with no pocContent", async () => {
    const tool = documentVulnerability(makeToolContext(rootPath));
    const { pocContent: _, ...input } = makeDocumentInput();
    const result = (await tool.execute?.(input, {
      toolCallId: "test",
      messages: [],
    })) as DocumentToolResult;

    expect(result.success).toBe(false);
    expect(result.error).toContain("pocContent is required");
  });

  it("cleans up the POC and returns judgeRejected when a completed judge rejects", async () => {
    mockedJudgeFinding.mockResolvedValue({
      decision: "contradicted",
      findingType: "vulnerability",
      confidence: 0.9,
      reasoning: "The PoC prints static text and does not prove exploitation.",
      concerns: ["PoC evidence is fabricated."],
      verificationSteps: ["Inspected PoC output."],
      toolEvidence: ["stdout contained only static text."],
      reproducedPoc: false,
      webResearchUsed: false,
      limitations: [],
    });

    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    })) as DocumentToolResult;

    expect(result.success).toBe(false);
    expect(result.judgeRejected).toBe(true);
    expect(result.judgeReasoning).toContain("does not prove exploitation");
    expect(existsSync(join(ctx.session.pocsPath, "poc_admin_data.sh"))).toBe(
      false,
    );
  });

  it("rejects an out-of-scope endpoint before POC/judge run (keeps infra findings out of the registry)", async () => {
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      { ...makeDocumentInput(), endpoint: "http://127.0.0.1:9000/metrics" },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult & { error?: string };

    expect(result.success).toBe(false);
    expect(result.error).toContain("Scope violation");
    // Fail closed before any judge/POC work.
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    expect(existsSync(join(ctx.session.pocsPath, "poc_admin_data.sh"))).toBe(
      false,
    );
  });

  it("keeps the claim as an unverified candidate when the judge agent fails", async () => {
    mockedJudgeFinding.mockRejectedValue(new Error("provider overloaded"));

    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    })) as DocumentToolResult & CandidateFields;

    expect(result.success).toBe(false);
    expect(result.judgeRejected).toBeUndefined();
    expect(result).toMatchObject({
      verificationInconclusive: true,
      unavailableReason: "judge-unavailable",
    });
    expect(result.judgeConfidence).toBe(0.4);
    expect(result.judgeConcerns?.[0]).toContain("infrastructure failed");
    expect(existsSync(join(ctx.session.pocsPath, "poc_admin_data.sh"))).toBe(
      true,
    );
    expect(findingFiles(rootPath)).toEqual([]);
  });

  it.each([
    {
      title: "Takeover of arbitrary listening sessions",
      impact:
        "An authenticated user can take over sessions without knowing their IDs.",
      status: "partial",
      decision: "confirmed",
      effect:
        "A caller wrote and read its own test data; no other session was affected.",
      prerequisites: ["Authenticated account", "Known session ID"],
    },
    {
      title: "OAuth authorization server fails to validate state",
      impact:
        "The server returning the client's state compromises the client's session.",
      status: "not-demonstrated",
      decision: "contradicted",
      effect: "Only expected authorization-server behavior was observed.",
      prerequisites: ["Authorization request includes client state"],
    },
    {
      title: "OAuth authorization server fails to validate state",
      impact:
        "The server returning the client's state compromises the client's session.",
      status: "not-demonstrated",
      decision: "confirmed",
      effect: "",
      prerequisites: [],
    },
  ] as const)("rejects $title ($decision) and reports assessed details", async ({
    title,
    impact,
    status,
    decision,
    effect,
    prerequisites,
  }) => {
    mockedJudgeFinding.mockResolvedValue({
      ...makeAcceptedJudgeResult(),
      decision,
      impactAssessment: { status, effect, prerequisites: [...prerequisites] },
    });
    mockedScoreFindingWithCVSS.mockClear();
    const ctx = makeToolContext(rootPath);

    const result = (await documentVulnerability(ctx).execute?.(
      { ...makeDocumentInput(), title, impact },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({ success: false, judgeRejected: true });
    expect(result.judgeReasoning).toBe(
      [
        decision === "confirmed"
          ? `The evidence does not establish the claimed security impact. ${makeAcceptedJudgeResult().reasoning}`
          : makeAcceptedJudgeResult().reasoning,
        ...(effect ? [`Observed effect: ${effect}`] : []),
        ...(prerequisites.length
          ? [`Prerequisites: ${prerequisites.join("; ")}`]
          : []),
      ].join("\n"),
    );
    expect(mockedScoreFindingWithCVSS).not.toHaveBeenCalled();
    expect(readdirSync(ctx.session.findingsPath)).toEqual([]);
  });

  it("scores only the demonstrated effect and carries the known-ID prerequisite without requiring a rerun", async () => {
    const impactAssessment = {
      status: "demonstrated",
      effect:
        "A signed-in non-owner modified test data in a known shared room.",
      prerequisites: ["Authenticated account", "Known non-listable room ID"],
    } as const;
    mockedJudgeFinding.mockResolvedValue({
      ...makeAcceptedJudgeResult(),
      reproducedPoc: false,
      impactAssessment: {
        ...impactAssessment,
        prerequisites: [...impactAssessment.prerequisites],
      },
    });
    mockedScoreFindingWithCVSS.mockClear();
    const ctx = makeToolContext(rootPath);
    const register = vi.fn(async (_finding: Finding) => ({ duplicate: false }));
    ctx.findingsRegistry = {
      isDuplicate: () => ({ duplicate: false }),
      register,
    } as unknown as typeof ctx.findingsRegistry;
    const submittedImpact =
      "Write access to a room if the caller already knows its ID.";
    const result = (await documentVulnerability(ctx).execute?.(
      {
        ...makeDocumentInput(),
        title: "Non-owner can modify a known shared room",
        impact: submittedImpact,
      },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    const storedImpact = `${impactAssessment.effect}\n\n**Prerequisites:**\n\n- Authenticated account\n- Known non-listable room ID`;
    expect(result).toMatchObject({
      success: true,
      finding: { impact: storedImpact },
    });
    expect(register).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ impact: storedImpact }),
    );
    expect(mockedScoreFindingWithCVSS).toHaveBeenCalledWith(
      expect.objectContaining({
        finding: expect.objectContaining({ impact: impactAssessment.effect }),
        verifiedImpact: {
          effect: impactAssessment.effect,
          prerequisites: impactAssessment.prerequisites,
        },
      }),
      expect.anything(),
      undefined,
      undefined,
      expect.anything(),
      expect.anything(),
    );
    const report = readFileSync(result.filepath!, "utf8");
    expect(report).not.toContain(submittedImpact);
    expect(report).toContain(`**Verified effect:** ${impactAssessment.effect}`);
    expect(report).toContain(
      "**Prerequisites:**\n\n- Authenticated account\n- Known non-listable room ID",
    );
    const consolidated = buildPentestReport([register.mock.calls[0][0]], {
      target: "https://example.test",
      model: "test-model",
      sessionId: ctx.session.id,
      mode: "blackbox",
    });
    expect(renderMarkdown(consolidated)).toContain(storedImpact);
    expect(JSON.parse(renderJson(consolidated))).toMatchObject({
      findings: [{ impact: storedImpact }],
    });
  });

  it("comments every line of a multiline PoC description", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());

    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      {
        ...makeDocumentInput(),
        pocDescription: "Safe description\nexit 42",
      },
      {
        toolCallId: "test",
        messages: [],
      },
    )) as DocumentToolResult;

    expect(result.success).toBe(true);
    const poc = readFileSync(
      join(ctx.session.pocsPath, "poc_admin_data.sh"),
      "utf8",
    );
    expect(poc).toContain("# POC: Safe description\n# exit 42");
    expect(poc).not.toContain("\nexit 42\n");
  });
});

// ---------------------------------------------------------------------------
// Finding Judge subagent lifecycle (regression for the judge rendering as a
// top-level sibling instead of nested under the invoking worker).
// ---------------------------------------------------------------------------

function makeAcceptedJudgeResult(): FindingJudgeResult {
  return {
    decision: "confirmed",
    findingType: "vulnerability",
    confidence: 0.95,
    reasoning: "Reproduced the PoC and confirmed the data exposure.",
    concerns: [],
    verificationSteps: ["Reran the PoC."],
    toolEvidence: ["stdout contained the leaked admin data."],
    impactAssessment: {
      status: "demonstrated",
      effect: "An unauthenticated caller obtained private admin data.",
      prerequisites: [],
    },
    reproducedPoc: true,
    webResearchUsed: false,
    limitations: [],
  };
}

describe("documentVulnerability credential provenance", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  it("records an empty credentialIds list for an unauthenticated proof", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const ctx = makeToolContext(rootPath);
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    })) as DocumentToolResult;

    expect(result.success).toBe(true);
    expect(result.finding?.credentialIds).toEqual([]);
  });

  it.each([
    ["carries the named assessment target", "app-api", "app-api"],
    ["omits the target when none is named", undefined, undefined],
  ])("%s on the finding", async (_, targetId, expected) => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const tool = documentVulnerability(makeToolContext(rootPath));
    const result = (await tool.execute?.(
      { ...makeDocumentInput(), targetId },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result.success).toBe(true);
    expect(result.finding?.targetId).toBe(expected);
  });

  it("persists known credential IDs on the finding without secret values", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const cm = new CredentialManager();
    const id = cm.addFromAuthCredentials({
      id: "cred-stable",
      username: "alice",
      password: "s3cret-password",
      role: "admin",
    });
    const base = makeToolContext(rootPath);
    const ctx = {
      ...base,
      credentialManager: cm,
      session: { ...base.session, credentialManager: cm },
    };
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      { ...makeDocumentInput(), credentialIds: [id] },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result.success).toBe(true);
    expect(result.finding?.credentialIds).toEqual(["cred-stable"]);
    expect(JSON.stringify(result.finding)).not.toContain("s3cret-password");
  });

  it("rejects unknown credential IDs before running the POC", async () => {
    const cm = new CredentialManager();
    cm.addFromAuthCredentials({
      id: "cred-known",
      username: "alice",
      password: "s3cret",
    });
    const base = makeToolContext(rootPath);
    const ctx = {
      ...base,
      credentialManager: cm,
      session: { ...base.session, credentialManager: cm },
    };
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(
      { ...makeDocumentInput(), credentialIds: ["cred-missing"] },
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult & { error?: string };

    expect(result.success).toBe(false);
    expect(result.error).toContain("cred-missing");
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    expect(existsSync(join(ctx.session.pocsPath, "poc_admin_data.sh"))).toBe(
      false,
    );
  });
});

describe("documentVulnerability finding-judge subagent lifecycle", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  it("nests the judge under the invoking worker via lifecycle events and a child bus", async () => {
    const parentBus = new AgentEventBus();
    const spawns: AgentEventMap["subagent-spawn"][] = [];
    const completes: AgentEventMap["subagent-complete"][] = [];
    const textDeltas: AgentEventMap["text-delta"][] = [];
    parentBus.on("subagent-spawn", (e) => spawns.push(e));
    parentBus.on("subagent-complete", (e) => completes.push(e));
    parentBus.on("text-delta", (e) => textDeltas.push(e));

    let judgeCtx: Parameters<typeof judgeFinding>[1] | undefined;
    mockedJudgeFinding.mockImplementation(async (_input, ctx) => {
      judgeCtx = ctx;
      // Simulate the judge agent streaming on the bus it was handed.
      ctx.eventBus?.emit("text-delta", { text: "verifying finding" });
      return makeAcceptedJudgeResult();
    });

    const ctx = {
      ...makeToolContext(rootPath),
      eventBus: parentBus,
      subagentId: "pentest-agent-worker-1",
    };
    const tool = documentVulnerability(ctx);
    const result = (await tool.execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    })) as DocumentToolResult;

    expect(result.success).toBe(true);

    // Lifecycle: one spawn + one complete, anchored to the worker.
    expect(spawns).toHaveLength(1);
    expect(spawns[0].name).toBe("Finding Judge");
    expect(spawns[0].subagentId).toMatch(/^ses_/);
    expect(spawns[0].parentSubagentId).toBe("pentest-agent-worker-1");

    expect(completes).toHaveLength(1);
    expect(completes[0].subagentId).toBe(spawns[0].subagentId);
    expect(completes[0].status).toBe("completed");
    expect(completes[0].parentSubagentId).toBe("pentest-agent-worker-1");

    // The judge ran on a child bus with the same id the spawn announced,
    // and its untagged events reach the parent tagged with that id.
    expect(judgeCtx?.subagentId).toBe(spawns[0].subagentId);
    expect(judgeCtx?.eventBus).toBeDefined();
    expect(judgeCtx?.eventBus).not.toBe(parentBus);
    expect(textDeltas).toHaveLength(1);
    expect(textDeltas[0].subagentId).toBe(spawns[0].subagentId);
  });

  it("allocates a fresh judge subagent id per invocation", async () => {
    const parentBus = new AgentEventBus();
    const spawns: AgentEventMap["subagent-spawn"][] = [];
    parentBus.on("subagent-spawn", (e) => spawns.push(e));
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());

    const ctx = {
      ...makeToolContext(rootPath),
      eventBus: parentBus,
      subagentId: "pentest-agent-worker-2",
    };
    const tool = documentVulnerability(ctx);
    await tool.execute?.(makeDocumentInput(), {
      toolCallId: "t1",
      messages: [],
    });
    await tool.execute?.(
      { ...makeDocumentInput(), title: "Second Finding" },
      { toolCallId: "t2", messages: [] },
    );

    expect(spawns).toHaveLength(2);
    expect(spawns[0].subagentId).not.toBe(spawns[1].subagentId);
  });

  it("spawns the judge top-level (no parentSubagentId) when the documenting agent has none", async () => {
    const parentBus = new AgentEventBus();
    const spawns: AgentEventMap["subagent-spawn"][] = [];
    parentBus.on("subagent-spawn", (e) => spawns.push(e));
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());

    const ctx = { ...makeToolContext(rootPath), eventBus: parentBus };
    const tool = documentVulnerability(ctx);
    await tool.execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    });

    expect(spawns).toHaveLength(1);
    expect(spawns[0].subagentId).toMatch(/^ses_/);
    expect(spawns[0].parentSubagentId).toBeUndefined();
  });

  it("marks the judge subagent failed when the judge agent fails", async () => {
    const parentBus = new AgentEventBus();
    const completes: AgentEventMap["subagent-complete"][] = [];
    parentBus.on("subagent-complete", (e) => completes.push(e));

    mockedJudgeFinding.mockRejectedValue(new Error("provider overloaded"));

    const ctx = {
      ...makeToolContext(rootPath),
      eventBus: parentBus,
      subagentId: "pentest-agent-worker-3",
    };
    const tool = documentVulnerability(ctx);
    await tool.execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    });

    expect(completes).toHaveLength(1);
    expect(completes[0].status).toBe("failed");
    expect(completes[0].parentSubagentId).toBe("pentest-agent-worker-3");
  });
});

describe("pocPortabilityErrors", () => {
  it.each([
    ["grep -oP", `id=$(echo "$r" | grep -oP '(?<=id":)[0-9]+')`],
    ["grep -P after an -e pattern", "grep -e foo -P flags.txt"],
    ["grep -P after the pattern", "grep foo -P flags.txt"],
    ["grep --perl-regexp", "grep --perl-regexp foo flags.txt"],
    ["bc", `total=$(echo "1 + 2" | bc)`],
    ["stat -c", "size=$(stat -c %s out.bin)"],
    ["date --rfc-3339", "now=$(date --rfc-3339=seconds)"],
  ])("rejects %s used as a command", (_name, line) => {
    expect(pocPortabilityErrors(`#!/bin/bash\n${line}`, "bash")).toHaveLength(
      1,
    );
  });

  it.each([
    [
      "a quoted header name",
      `curl -sI "$T" | grep -i "Content-Security-Policy"`,
    ],
    [
      "an unquoted -P lookalike",
      "curl -sI $T | grep -i Content-Security-Policy",
    ],
    ["bc inside a string", `echo "abc | bc is not installed"`],
    ["a comment", "# grep -P and stat -c are avoided here"],
    ["another tool's -P flag", "grep -c ok out.txt | xargs -P 4 echo"],
    ["seq", "for i in $(seq 1 5); do echo $i; done"],
    ["a multiline quoted body", `curl -d '{"cmd":\n"stat -c %s f | bc"}' $T`],
    ["a heredoc body", "cat <<EOF > body.txt\nstat -c %s f\ngrep -P x\nEOF"],
    ["a literal -P pattern after --", "grep -c -- -P flags.txt"],
    ["a -P pattern given to -e", "grep -e -P flags.txt"],
    ["a -P pattern given to a flag cluster ending in -e", "grep -ce -P f"],
    ["a -P file name given to -f", "grep -f -P flags.txt"],
    ["a pattern attached to -e", "grep -ePATH flags.txt"],
    ["a -P operand of a long option", "grep --regexp -P flags.txt"],
  ])("accepts %s", (_name, line) => {
    expect(pocPortabilityErrors(`#!/bin/bash\n${line}`, "bash")).toEqual([]);
  });

  it("ignores python and javascript", () => {
    expect(pocPortabilityErrors("grep -P x | bc", "python")).toEqual([]);
  });
});

describe("validatePocPortability", () => {
  describe("bash scripts", () => {
    it("detects grep -oP (Perl regex)", () => {
      const script = `#!/bin/bash
response=$(curl -s http://target.com/api/test)
id=$(echo "$response" | grep -oP '(?<=id":)[0-9]+')
echo "ID: $id"`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("grep -P or grep -oP");
      expect(warnings[0]).toContain("grep -E");
    });

    it("detects grep -P (Perl regex)", () => {
      const script = `#!/bin/bash
grep -P 'pattern' file.txt`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("grep -P or grep -oP");
    });

    it("detects grep -Po (flag ordering variant)", () => {
      const script = `#!/bin/bash
curl -s http://target.com | grep -Po '(?<=id":)[0-9]+'`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("grep -P or grep -oP");
    });

    it("detects grep -Poi (multiple flags with P)", () => {
      const script = `#!/bin/bash
grep -Poi 'pattern' file.txt`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("grep -P or grep -oP");
    });

    it("detects grep with separate flag groups (grep -i -P)", () => {
      const script = `#!/bin/bash
curl -s http://target.com | grep -i -P '(?<=id":)[0-9]+'`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("grep -P or grep -oP");
    });

    it("detects grep with multiple separate flags (grep -o -P)", () => {
      const script = `#!/bin/bash
grep -o -P 'pattern' file.txt`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("grep -P or grep -oP");
    });

    it("detects bc usage (piped)", () => {
      const script = `#!/bin/bash
result=$(echo "scale=2; 10 / 3" | bc)
echo "Result: $result"`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("bc command detected");
      expect(warnings[0]).toContain("$(( ))");
    });

    it("detects standalone bc usage on any line", () => {
      const script = `#!/bin/bash
echo "1+1" > calc.txt
bc < calc.txt`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("bc command detected");
    });

    it("detects bc in command substitution $(bc ...)", () => {
      const script = `#!/bin/bash
result=$(bc <<< "scale=2; 10/3")
echo "$result"`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("bc command detected");
    });

    it("detects bc in backtick command substitution", () => {
      const script = `#!/bin/bash
result=\`bc -l <<< "sqrt(2)"\`
echo "$result"`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("bc command detected");
    });

    it("does not warn about bc if it's checked first", () => {
      const script = `#!/bin/bash
if command -v bc >/dev/null 2>&1; then
  result=$(echo "scale=2; 10 / 3" | bc)
else
  result=$(python3 -c "print(10/3)")
fi`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(0);
    });

    it("detects GNU stat -c flag", () => {
      const script = `#!/bin/bash
stat -c '%s' /path/to/file`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("stat -c");
      expect(warnings[0]).toContain("GNU-specific");
    });

    it("detects GNU date long options", () => {
      const script = `#!/bin/bash
date --rfc-3339=seconds`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("GNU date long options");
    });

    it("detects seq usage", () => {
      const script = `#!/bin/bash
for i in $(seq 1 10); do
  echo $i
done`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("seq");
      expect(warnings[0]).toContain("brace expansion");
    });

    it("does not warn about seq if it's checked first", () => {
      const script = `#!/bin/bash
if which seq >/dev/null 2>&1; then
  for i in $(seq 1 10); do echo $i; done
else
  for i in {1..10}; do echo $i; done
fi`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(0);
    });

    it("detects multiple portability issues", () => {
      const script = `#!/bin/bash
id=$(curl -s http://target.com | grep -oP '(?<=id":)[0-9]+')
result=$(echo "scale=2; $id / 3" | bc)
stat -c '%s' /tmp/output
date --rfc-3339=seconds`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings.length).toBeGreaterThanOrEqual(4);
      expect(warnings.some((w) => w.includes("grep -P"))).toBe(true);
      expect(warnings.some((w) => w.includes("bc"))).toBe(true);
      expect(warnings.some((w) => w.includes("stat -c"))).toBe(true);
      expect(warnings.some((w) => w.includes("date"))).toBe(true);
    });

    it("returns empty array for portable bash script", () => {
      const script = `#!/bin/bash
set -e

response=$(curl -s http://target.com/api/test)
id=$(echo "$response" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')

# Use shell arithmetic instead of bc
count=$((id * 2))

for i in {1..10}; do
  echo "Test iteration $i"
  curl -X POST "http://target.com/api/item/$id"
done

echo "Success: exploited endpoint with ID $id"
exit 0`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(0);
    });

    it("does not flag netstat -c (not the same as stat -c)", () => {
      const script = `#!/bin/bash
# Monitor network connections continuously
netstat -c`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(0);
    });

    it("does not flag vmstat or other *stat commands", () => {
      const script = `#!/bin/bash
vmstat -c 5
iostat -c 10`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(0);
    });

    it("does not flag update --fix-broken or similar date substrings", () => {
      const script = `#!/bin/bash
apt-get update --fix-broken
candidate --list`;

      const warnings = validatePocPortability(script, "bash");

      expect(warnings).toHaveLength(0);
    });
  });

  describe("python scripts", () => {
    it("returns empty array for python scripts", () => {
      const script = `#!/usr/bin/env python3
import requests
response = requests.get('http://target.com')
print(response.text)`;

      const warnings = validatePocPortability(script, "python");

      expect(warnings).toHaveLength(0);
    });

    it("does not validate portability for python", () => {
      // Even with bash-style commands in comments or strings,
      // we don't validate Python scripts
      const script = `#!/usr/bin/env python3
# This grep -oP would fail on macOS
import subprocess
subprocess.run(['grep', '-E', 'pattern'])`;

      const warnings = validatePocPortability(script, "python");

      expect(warnings).toHaveLength(0);
    });
  });

  describe("javascript scripts", () => {
    it("returns empty array for javascript scripts", () => {
      const script = `#!/usr/bin/env node
const axios = require('axios');
axios.get('http://target.com')
  .then(response => console.log(response.data));`;

      const warnings = validatePocPortability(script, "javascript");

      expect(warnings).toHaveLength(0);
    });
  });
});

// ---------------------------------------------------------------------------
// CVSS scoring fallback. A failed scorer substitutes FALLBACK_CVSS, which sets
// the finding's severity too, so the failure has to be visible in the logs and
// flagged on the finding.
// ---------------------------------------------------------------------------

describe("documentVulnerability CVSS fallback", () => {
  let rootPath: string;
  let logLines: string[];

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-cvss-fallback-"));
    mockedJudgeFinding.mockReset();
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    logLines = [];
    process.env.PENSAR_LOG_FORMAT = "json";
    setLogSink((line) => logLines.push(line));
  });

  afterEach(() => {
    setLogSink(null);
    delete process.env.PENSAR_LOG_FORMAT;
    rmSync(rootPath, { recursive: true, force: true });
  });

  function readPersistedFinding(findingsPath: string) {
    const jsonFile = readdirSync(findingsPath).find((f) => f.endsWith(".json"));
    if (!jsonFile) throw new Error("no finding JSON was persisted");
    return JSON.parse(readFileSync(join(findingsPath, jsonFile), "utf8")) as {
      severity: string;
      cvss: { scored: boolean; score: number; vectorString: string };
    };
  }

  it("marks the finding unscored and warns with the real error", async () => {
    mockedScoreFindingWithCVSS.mockRejectedValueOnce(
      new Error("response did not match schema"),
    );

    const ctx = makeToolContext(rootPath);
    const result = (await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result.success).toBe(true);

    const persisted = readPersistedFinding(ctx.session.findingsPath);
    expect(persisted.cvss.scored).toBe(false);
    expect(persisted.cvss.score).toBe(5.0);
    expect(persisted.cvss.vectorString).toBe("");

    const warning = logLines
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .find((record) => record.level === "WARN" && record.cancelled === false);
    expect(warning?.msg).toBe(
      "CVSS scoring fell back to estimated MEDIUM severity",
    );
    expect(warning?.error).toBe("response did not match schema");
  });

  it("does not retry a failed scorer", async () => {
    mockedScoreFindingWithCVSS.mockClear();
    mockedScoreFindingWithCVSS.mockRejectedValueOnce(
      new Error("response did not match schema"),
    );

    await documentVulnerability(makeToolContext(rootPath)).execute?.(
      makeDocumentInput(),
      { toolCallId: "test", messages: [] },
    );

    expect(mockedScoreFindingWithCVSS).toHaveBeenCalledTimes(1);
  });

  it("marks the finding scored when the scorer succeeds", async () => {
    const ctx = makeToolContext(rootPath);
    await documentVulnerability(ctx).execute?.(makeDocumentInput(), {
      toolCallId: "test",
      messages: [],
    });

    const persisted = readPersistedFinding(ctx.session.findingsPath);
    expect(persisted.cvss.scored).toBe(true);
    expect(persisted.cvss.vectorString).toContain("CVSS:4.0/");
    expect(
      logLines.some((line) => line.includes("fell back to estimated MEDIUM")),
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// PoC + finding writes route through ctx.backends.fs, once, with no direct
// host `pocsPath`/`findingsPath` write bypassing the backend.
// ---------------------------------------------------------------------------

describe("documentVulnerability writes through ctx.backends.fs", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-backend-"));
    mockedJudgeFinding.mockReset();
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  it("preserves both summary entries when findings finish concurrently", async () => {
    const first = makeToolContext(rootPath);
    const second = makeToolContext(rootPath);
    const results = await Promise.all(
      [first, second].map((ctx, i) =>
        documentVulnerability(ctx).execute?.(
          {
            ...makeDocumentInput(),
            title: `Finding ${i}`,
            pocName: `concurrent_${i}`,
          },
          { toolCallId: `finding-${i}`, messages: [] },
        ),
      ),
    );
    for (const result of results)
      expect(result).toMatchObject({ success: true });
    const summary = readFileSync(join(rootPath, "findings-summary.md"), "utf8");
    expect(summary).toContain("Finding 0");
    expect(summary).toContain("Finding 1");
  });

  it.each([
    "accepted",
    "rejected",
    "duplicate",
  ])("keeps classic sandbox PoCs owned and cleans up %s findings", async (outcome) => {
    const ctx = makeToolContext(rootPath);
    if (outcome === "rejected")
      mockedJudgeFinding.mockResolvedValue({
        ...makeAcceptedJudgeResult(),
        decision: "contradicted",
      });
    if (outcome === "duplicate")
      ctx.findingsRegistry = {
        isDuplicate: () => ({ duplicate: false }),
        register: async () => ({ duplicate: true }),
      } as unknown as typeof ctx.findingsRegistry;
    const remoteRoot = mkdtempSync(join(rootPath, "remote-"));
    const remoteShell = new PerCommandShell({ cwd: remoteRoot });
    ctx.agentCwd = remoteRoot;
    const execute = vi.fn(
      async (
        command: string,
        opts?: {
          timeout?: number;
          cwd?: string;
          envVars?: Record<string, string>;
        },
      ) => {
        const result = await remoteShell.execute(command, {
          cwd: opts?.cwd ?? remoteRoot,
          env: opts?.envVars,
          timeoutSeconds: opts?.timeout,
        });
        return { ...result, success: result.exitCode === 0 };
      },
    );
    ctx.sandbox = { type: "linux", execute };
    const hostExecute = vi.spyOn(ctx.commandShell!, "execute");
    const result = await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "test", messages: [] },
    );
    expect(result).toMatchObject({ success: outcome === "accepted" });
    if (outcome === "rejected")
      expect(result).toMatchObject({ judgeRejected: true });
    if (outcome === "duplicate")
      expect(result).toMatchObject({ duplicate: true });
    expect(execute).toHaveBeenCalledWith(
      `bash '${posix.join(remoteRoot, ".pensar/pocs/poc_admin_data.sh")}'`,
      expect.objectContaining({ timeout: 60, cwd: remoteRoot }),
    );
    const remotePath = posix.join(remoteRoot, ".pensar/pocs/poc_admin_data.sh");
    expect(existsSync(remotePath)).toBe(false);
    await remoteShell.dispose();
    expect(hostExecute).not.toHaveBeenCalled();
    expect(existsSync(join(ctx.session.pocsPath, "poc_admin_data.sh"))).toBe(
      outcome === "accepted",
    );
    expect(
      readdirSync(ctx.session.findingsPath).some((path) =>
        path.endsWith(".json"),
      ),
    ).toBe(outcome === "accepted");
  });

  it.each([
    undefined,
    "/workspace/repo/endpoints/endpoint-a",
  ])("keeps sandbox artifacts in the configured POSIX root %s", async (remoteFileWorkspaceRoot) => {
    const base = makeToolContext(rootPath);
    base.session.config = { ...base.session.config, remoteFileWorkspaceRoot };
    const artifactsRoot = `${remoteFileWorkspaceRoot ?? "/workspace/repo"}/.pensar`;
    const local = LocalBackends(base);
    const writes: string[] = [];
    const ctx = {
      ...base,
      backends: {
        ...local,
        sandboxed: true,
        fs: {
          ...local.fs,
          write: async (path: string) => {
            writes.push(path);
            return { success: true, path, error: "" };
          },
          readRaw: async (path: string) => ({
            success: !path.includes("/candidates/"),
            notFound: path.includes("/candidates/"),
            content: "",
            path,
            error: "",
          }),
        },
        command: {
          async *run() {
            yield {
              type: "stdout" as const,
              seq: 0,
              bytes: "admin data leaked",
            };
            yield { type: "end" as const, exitCode: 0, timedOut: false };
          },
        },
      },
    };
    const result = await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "remote", messages: [] },
    );
    expect(result).toMatchObject({ success: true });
    expect(
      writes.some((path) =>
        new RegExp(
          `^${artifactsRoot}/pocs/poc_admin_data-[0-9a-f]{64}\\.sh$`,
        ).test(path),
      ),
    ).toBe(true);
    expect(
      writes.some(
        (path) =>
          path.startsWith(`${artifactsRoot}/findings/`) &&
          path.endsWith(".json"),
      ),
    ).toBe(true);
    expect(writes).toContain(`${artifactsRoot}/findings-summary.md`);
    expect(writes.every((path) => !path.includes("\\"))).toBe(true);
  });

  it("writes the PoC and the finding json/md via the injected backend, not a second host write", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const writeSpy = vi.fn(local.fs.write.bind(local.fs));
    const backends = { ...local, fs: { ...local.fs, write: writeSpy } };
    const ctx = { ...base, backends: backends as ToolBackends };

    const result = (await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult;

    expect(result.success).toBe(true);

    const writtenPaths = writeSpy.mock.calls.map((c) => c[0]);
    const pocPath =
      writtenPaths.find((p) => /poc_admin_data-[0-9a-f]{64}\.sh$/.test(p)) ??
      "";
    expect(pocPath.startsWith(ctx.session.pocsPath)).toBe(true);
    expect(writtenPaths.some((p) => p.endsWith(".json"))).toBe(true);
    expect(writtenPaths.some((p) => p.endsWith(".md"))).toBe(true);

    // The backend call actually produced the file — no separate host write.
    expect(existsSync(pocPath)).toBe(true);
    expect(readFileSync(pocPath, "utf8")).toContain("admin data leaked");
  });

  it("throws (and unregisters the finding) when the injected backend fails to write the finding json", async () => {
    const findingsRegistry = {
      isDuplicate: () => ({ duplicate: false }),
      register: vi.fn(async () => ({ duplicate: false })),
      unregister: vi.fn(async () => {}),
    };
    const base = {
      ...makeToolContext(rootPath),
      findingsRegistry: findingsRegistry as never,
    };
    const local = LocalBackends(base);
    const writeSpy = vi.fn(
      async (
        path: string,
        content: string,
        o: { mode: "create" | "overwrite" },
      ) => {
        if (path.endsWith(".json")) {
          return { success: false, error: "disk full", path };
        }
        return local.fs.write(path, content, o);
      },
    );
    const backends = { ...local, fs: { ...local.fs, write: writeSpy } };
    const ctx = { ...base, backends: backends as ToolBackends };

    const result = (await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "test", messages: [] },
    )) as DocumentToolResult & { error?: string };

    expect(result.success).toBe(false);
    expect(result.error).toContain("disk full");
    expect(findingsRegistry.unregister).toHaveBeenCalled();
  });
});

function sha256(content: string): string {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

describe("documentVulnerability native syntax checks", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  // Classic-sandbox harness: file ops and commands all route through the
  // sandbox transport (a real shell at remoteRoot), never the host shell.
  function sandboxContext(
    intercept?: (
      command: string,
    ) => { exitCode: number; stdout: string; stderr: string } | undefined,
  ) {
    const ctx = makeToolContext(rootPath);
    const remoteRoot = mkdtempSync(join(rootPath, "remote-"));
    const remoteShell = new PerCommandShell({ cwd: remoteRoot });
    createdShells.push(remoteShell);
    ctx.agentCwd = remoteRoot;
    const commands: Array<{ command: string; cwd?: string; timeout?: number }> =
      [];
    const scriptBytes: Array<{ command: string; bytes: string }> = [];
    const execute = vi.fn(
      async (
        command: string,
        opts?: {
          timeout?: number;
          cwd?: string;
          envVars?: Record<string, string>;
        },
      ) => {
        commands.push({ command, cwd: opts?.cwd, timeout: opts?.timeout });
        const intercepted = intercept?.(command);
        if (intercepted)
          return { ...intercepted, success: intercepted.exitCode === 0 };
        const scriptPath = (command.split(" ").pop() ?? "").replace(
          /^'|'$/g,
          "",
        );
        if (scriptPath.includes(".pensar/pocs/") && existsSync(scriptPath))
          scriptBytes.push({
            command,
            bytes: readFileSync(scriptPath, "utf8"),
          });
        const result = await remoteShell.execute(command, {
          cwd: opts?.cwd ?? remoteRoot,
          env: opts?.envVars,
          timeoutSeconds: opts?.timeout,
        });
        return { ...result, success: result.exitCode === 0 };
      },
    );
    ctx.sandbox = { type: "linux", execute };
    return { ctx, commands, scriptBytes, remoteRoot };
  }

  it("blocks an intentionally malformed PoC before execution, with file/line feedback", async () => {
    const { ctx, commands, remoteRoot } = sandboxContext();
    const input = makeDocumentInput();
    input.pocName = "broken_syntax";
    input.pocContent = 'if [ -n x ]; then\n  echo "unclosed"\n';

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "syntax",
      messages: [],
    })) as DocumentToolResult & {
      syntaxFailed?: boolean;
      syntaxCheck?: ScriptSyntaxResult;
      message?: string;
    };

    expect(result).toMatchObject({ success: false, syntaxFailed: true });
    expect(result.syntaxCheck?.status).toBe("invalid");
    expect(result.syntaxCheck?.detail).toMatch(
      /poc_broken_syntax\.sh:\d+: syntax error/,
    );
    expect(result.syntaxCheck?.contentHash).toBeTruthy();
    expect(result.message).toContain("syntax check");
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    // The prepared executable was checked but never run.
    const staged = posix.join(remoteRoot, ".pensar/pocs/poc_broken_syntax.sh");
    expect(commands.some((c) => c.command === `bash -n '${staged}'`)).toBe(
      true,
    );
    expect(commands.some((c) => c.command === `bash '${staged}'`)).toBe(false);
    expect(existsSync(staged)).toBe(false);
    expect(existsSync(join(ctx.session.pocsPath, "poc_broken_syntax.sh"))).toBe(
      false,
    );
  });

  it("checks the exact staged bytes with the execution cwd before running them", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, commands, scriptBytes, remoteRoot } = sandboxContext();

    const result = (await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "syntax-ok", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({ success: true });
    const staged = posix.join(remoteRoot, ".pensar/pocs/poc_admin_data.sh");
    const check = commands.find((c) => c.command === `bash -n '${staged}'`);
    const run = commands.find((c) => c.command === `bash '${staged}'`);
    expect(check).toBeTruthy();
    expect(run).toBeTruthy();
    expect(commands.indexOf(check as never)).toBeLessThan(
      commands.indexOf(run as never),
    );
    // Same per-command cwd isolation and a bounded check deadline.
    expect(check?.cwd).toBe(remoteRoot);
    expect(check?.timeout).toBe(5);
    expect(run?.cwd).toBe(remoteRoot);
    expect(run?.timeout).toBe(60);
    // The checked bytes are the executed bytes: the generated script with
    // shebang and header, not the agent's raw pocContent.
    const checked = scriptBytes.find(
      (e) => e.command === check?.command,
    )?.bytes;
    const executed = scriptBytes.find((e) => e.command === run?.command)?.bytes;
    expect(checked).toBeTruthy();
    expect(checked).toBe(executed);
    expect(checked?.startsWith("#!/bin/bash\n# POC:")).toBe(true);
    expect(checked?.includes("set -e")).toBe(true);
    expect(checked?.includes('echo "admin data leaked"')).toBe(true);
    expect(checked).not.toBe(makeDocumentInput().pocContent);
    // The surfaced verdict certifies exactly those bytes by hash.
    const typedResult = result as DocumentToolResult & {
      syntaxCheck?: ScriptSyntaxResult;
    };
    expect(typedResult.syntaxCheck?.status).toBe("valid");
    expect(typedResult.syntaxCheck?.contentHash).toBe(
      sha256(checked as string),
    );
  });

  it.each([
    false,
    true,
  ])("removes only the current staged script (preexisting: %s)", async (preexisting) => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, remoteRoot } = sandboxContext();
    const stagedDir = posix.join(remoteRoot, ".pensar/pocs");
    const staged = posix.join(stagedDir, "poc_admin_data.sh");
    if (preexisting) {
      mkdirSync(stagedDir, { recursive: true });
      writeFileSync(staged, "previous staged copy");
    }

    const result = await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "staged-cleanup", messages: [] },
    );

    expect(result).toMatchObject({ success: true });
    expect(readdirSync(stagedDir)).toEqual(
      preexisting ? ["poc_admin_data.sh"] : [],
    );
    if (preexisting)
      expect(readFileSync(staged, "utf8")).toBe("previous staged copy");
    expect(existsSync(join(ctx.session.pocsPath, "poc_admin_data.sh"))).toBe(
      true,
    );
  });

  it("checks generated JavaScript with node before executing it", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, commands, remoteRoot } = sandboxContext();
    const input = {
      ...makeDocumentInput(),
      pocType: "javascript" as const,
      pocName: "js_poc",
      pocContent: 'console.log("js poc ok");',
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "js",
      messages: [],
    })) as DocumentToolResult;

    expect(result).toMatchObject({ success: true });
    const staged = posix.join(remoteRoot, ".pensar/pocs/poc_js_poc.js");
    const check = commands.find(
      (c) => c.command === `node --check '${staged}'`,
    );
    const run = commands.find((c) => c.command === `node '${staged}'`);
    expect(check).toBeTruthy();
    expect(run).toBeTruthy();
    expect(commands.indexOf(check as never)).toBeLessThan(
      commands.indexOf(run as never),
    );
  });

  it("still executes and documents the PoC when the checker is missing (unchecked)", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, commands, remoteRoot } = sandboxContext((command) =>
      command.includes("bash -n ")
        ? { exitCode: 127, stdout: "", stderr: "bash: command not found" }
        : undefined,
    );

    const result = (await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "unchecked", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({ success: true });
    const staged = posix.join(remoteRoot, ".pensar/pocs/poc_admin_data.sh");
    expect(commands.some((c) => c.command === `bash -n '${staged}'`)).toBe(
      true,
    );
    expect(commands.some((c) => c.command === `bash '${staged}'`)).toBe(true);
  });

  it("passes the configured environment to both checker and execution through injected backends", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const ctx = makeToolContext(rootPath);
    ctx.environmentVariables = {
      PATH: "/custom/bin",
      APEX_ENV_MARKER: "configured",
    };
    const local = LocalBackends(ctx);
    const run = vi.fn<ToolBackends["command"]["run"]>(async function* () {
      yield { type: "stdout" as const, seq: 0, bytes: "admin data leaked" };
      yield { type: "end" as const, exitCode: 0, timedOut: false };
    });
    ctx.backends = {
      ...local,
      command: { run },
    } as unknown as ToolBackends;

    const result = (await documentVulnerability(ctx).execute?.(
      makeDocumentInput(),
      { toolCallId: "env", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({ success: true });
    const durablePoc = /poc_admin_data-[0-9a-f]{64}\.sh'$/;
    const check = run.mock.calls.find(
      (c) => c[0].startsWith("bash -n '") && durablePoc.test(c[0]),
    );
    const executed = run.mock.calls.find(
      (c) => c[0].startsWith("bash '") && durablePoc.test(c[0]),
    );
    expect(check?.[1]).toMatchObject({
      envVars: { PATH: "/custom/bin", APEX_ENV_MARKER: "configured" },
    });
    expect(executed?.[1]).toMatchObject({
      envVars: { PATH: "/custom/bin", APEX_ENV_MARKER: "configured" },
    });
  });

  it("blocks a python PoC whose top-level return only full compilation rejects", async () => {
    const { ctx, commands, remoteRoot } = sandboxContext();
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "py_return",
      pocContent: "return 1",
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "py",
      messages: [],
    })) as DocumentToolResult & {
      syntaxFailed?: boolean;
      syntaxCheck?: ScriptSyntaxResult;
    };

    expect(result).toMatchObject({ success: false, syntaxFailed: true });
    expect(result.syntaxCheck?.status).toBe("invalid");
    expect(result.syntaxCheck?.detail).toMatch(/return.*outside function/);
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    const staged = posix.join(remoteRoot, ".pensar/pocs/poc_py_return.py");
    expect(commands.some((c) => c.command === `python3 '${staged}'`)).toBe(
      false,
    );
  });

  it("blocks a valid python generator whose declared emitted JavaScript is invalid", async () => {
    const { ctx, commands, remoteRoot } = sandboxContext();
    const emitted = "const = 1;\n";
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "gen_emit",
      pocContent: [
        'with open("poc_bad_emit.js", "w") as f:',
        '    f.write("const = 1;")',
        "    f.write(chr(10))",
        'print("emitted")',
      ].join("\n"),
      generatedExecutableArtifacts: [
        { path: "poc_bad_emit.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "gen",
      messages: [],
    })) as DocumentToolResult & {
      syntaxFailed?: boolean;
      syntaxCheck?: ScriptSyntaxResult;
      generatedArtifactChecks?: Array<
        {
          path: string;
          language: string;
        } & ScriptSyntaxResult
      >;
      message?: string;
    };

    expect(result).toMatchObject({ success: false, syntaxFailed: true });
    // The wrapper itself parsed fine; only the declared emitted artifact failed.
    expect(result.syntaxCheck?.status).toBe("valid");
    expect(result.generatedArtifactChecks).toHaveLength(1);
    const artifact = result.generatedArtifactChecks?.[0];
    expect(artifact).toMatchObject({
      path: "poc_bad_emit.js",
      language: "javascript",
      status: "invalid",
    });
    expect(artifact?.detail).toMatch(
      /poc_bad_emit\.js:1: SyntaxError: Unexpected token/,
    );
    expect(artifact?.contentHash).toBe(sha256(emitted));
    expect(result.message).toContain("Generated executable");
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    // Declared artifacts are checked, never mutated or deleted.
    expect(existsSync(posix.join(remoteRoot, "poc_bad_emit.js"))).toBe(true);
    // The wrapper PoC itself was still executed once, then cleaned up.
    const stagedWrapper = posix.join(
      remoteRoot,
      ".pensar/pocs/poc_gen_emit.py",
    );
    expect(
      commands.some((c) => c.command === `python3 '${stagedWrapper}'`),
    ).toBe(true);
    expect(existsSync(stagedWrapper)).toBe(false);
    expect(existsSync(join(ctx.session.pocsPath, "poc_gen_emit.py"))).toBe(
      false,
    );
  });

  it("documents a generator whose declared emitted artifact parses, certifying it by hash", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, remoteRoot } = sandboxContext();
    const secret = "synthetic-path-token";
    ctx.secretValues = [secret];
    const artifactPath = `poc_good_emit_${secret}.js`;
    const emitted = 'console.log("emitted ok");\n';
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "gen_good",
      pocContent: [
        `with open("${artifactPath}", "w") as f:`,
        '    f.write("console.log(" + chr(34) + "emitted ok" + chr(34) + ");")',
        "    f.write(chr(10))",
        'print("emitted")',
      ].join("\n"),
      generatedExecutableArtifacts: [
        { path: artifactPath, language: "javascript" as const },
      ],
      attackPath: [{ relationshipType: `relationship ${secret}` }],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "gen-ok",
      messages: [],
    })) as DocumentToolResult & {
      syntaxCheck?: ScriptSyntaxResult;
      generatedArtifactChecks?: Array<
        {
          path: string;
          language: string;
        } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({
      success: true,
      finding: {
        attackPath: [{ relationshipType: "relationship [REDACTED]" }],
      },
    });
    expect(result.syntaxCheck?.status).toBe("valid");
    expect(result.generatedArtifactChecks).toHaveLength(1);
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "poc_good_emit_[REDACTED].js",
      language: "javascript",
      status: "valid",
    });
    expect(result.generatedArtifactChecks?.[0]?.contentHash).toBe(
      sha256(emitted),
    );
    expect(existsSync(posix.join(remoteRoot, artifactPath))).toBe(true);
  });

  it("surfaces unchecked, without blocking, when a declared artifact is absent after the run", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx } = sandboxContext();
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "gen_missing",
      pocContent: 'print("no emission")',
      generatedExecutableArtifacts: [
        { path: "never_emitted.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "gen-missing",
      messages: [],
    })) as DocumentToolResult & {
      generatedArtifactChecks?: Array<
        {
          path: string;
          language: string;
        } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({ success: true });
    expect(result.generatedArtifactChecks).toHaveLength(1);
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "never_emitted.js",
      status: "unchecked",
    });
    expect(result.generatedArtifactChecks?.[0]?.reason).toContain(
      "could not read the script bytes",
    );
  });

  it("rejects a declared artifact path that escapes the workspace before anything runs", async () => {
    const { ctx, commands } = sandboxContext();
    const input = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "../../outside.js", language: "bash" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "escape",
      messages: [],
    })) as DocumentToolResult & { message?: string };

    expect(result).toMatchObject({ success: false });
    expect(result.message).toContain(
      "Generated executable declaration rejected",
    );
    expect(result.message).toContain("escapes");
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    // Nothing was staged, checked or executed.
    expect(commands.some((c) => c.command.includes("bash -n "))).toBe(false);
    expect(commands.some((c) => /^bash '/.test(c.command))).toBe(false);
  });
});

describe("documentVulnerability local retained PoC checks (confined helper workspace)", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  // Local harness mirroring helper agents: a confined file workspace for
  // file tools and commands, with session PoC artifacts retained under a
  // separate session root that the workspace backend must reject.
  function localContext() {
    const ctx = makeToolContext(rootPath);
    const helperRoot = mkdtempSync(join(rootPath, "helper-"));
    ctx.agentCwd = helperRoot;
    ctx.fileWorkspaceRoot = helperRoot;
    return { ctx, helperRoot };
  }

  it("checks the retained local PoC through the artifact owner despite the confined workspace", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx } = localContext();
    const argv = vi.spyOn(PerCommandShell.prototype, "executeArgv");
    try {
      const result = (await documentVulnerability(ctx).execute?.(
        makeDocumentInput(),
        { toolCallId: "local-ok", messages: [] },
      )) as DocumentToolResult & { syntaxCheck?: ScriptSyntaxResult };

      expect(result).toMatchObject({ success: true });
      // The check actually ran and decided, instead of silently reading
      // through the confined workspace backend and yielding unchecked.
      expect(result.syntaxCheck?.status).toBe("valid");
      const retained = join(ctx.session.pocsPath, "poc_admin_data.sh");
      expect(result.syntaxCheck?.contentHash).toBe(
        sha256(readFileSync(retained, "utf8")),
      );
      expect(
        argv.mock.calls.some(
          ([runner, args]) => runner === "bash" && args[0] === "-n",
        ),
      ).toBe(true);
    } finally {
      argv.mockRestore();
    }
  });

  it("blocks an invalid retained local PoC before execution", async () => {
    const { ctx } = localContext();
    const input = makeDocumentInput();
    input.pocName = "local_broken";
    input.pocContent = 'if [ -n x ]; then\n  echo "unclosed"\n';

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "local-bad",
      messages: [],
    })) as DocumentToolResult & {
      syntaxFailed?: boolean;
      syntaxCheck?: ScriptSyntaxResult;
    };

    expect(result).toMatchObject({ success: false, syntaxFailed: true });
    expect(result.syntaxCheck?.status).toBe("invalid");
    expect(result.syntaxCheck?.detail).toMatch(
      /poc_local_broken\.sh:\d+: syntax error/,
    );
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    expect(existsSync(join(ctx.session.pocsPath, "poc_local_broken.sh"))).toBe(
      false,
    );
  });

  it("bounds the retained-artifact read: oversized scripts surface as unchecked and still run", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx } = localContext();
    const input = makeDocumentInput();
    input.pocName = "oversized";
    input.pocContent = "x=1\n".repeat(270_000);
    const argv = vi.spyOn(PerCommandShell.prototype, "executeArgv");
    try {
      const result = (await documentVulnerability(ctx).execute?.(input, {
        toolCallId: "local-big",
        messages: [],
      })) as DocumentToolResult & { syntaxCheck?: ScriptSyntaxResult };

      expect(result).toMatchObject({ success: true });
      expect(result.syntaxCheck?.status).toBe("unchecked");
      expect(result.syntaxCheck?.reason).toContain("limit");
      // No checker ran at all: the read was refused by the byte cap first.
      expect(
        argv.mock.calls.some(
          ([runner, args]) => runner === "bash" && args[0] === "-n",
        ),
      ).toBe(false);
    } finally {
      argv.mockRestore();
    }
  });

  it("checks a declared emitted artifact inside the confined helper workspace", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, helperRoot } = localContext();
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "local_gen",
      pocContent: [
        'with open("poc_local_emit.js", "w") as f:',
        '    f.write("console.log(" + chr(34) + "emitted ok" + chr(34) + ");")',
        "    f.write(chr(10))",
        'print("emitted")',
      ].join("\n"),
      generatedExecutableArtifacts: [
        { path: "poc_local_emit.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "local-gen",
      messages: [],
    })) as DocumentToolResult & {
      syntaxCheck?: ScriptSyntaxResult;
      generatedArtifactChecks?: Array<
        { path: string; language: string } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({ success: true });
    // The retained wrapper was checked through the artifact owner; the
    // declared emission was checked through the confined workspace backend.
    expect(result.syntaxCheck?.status).toBe("valid");
    expect(result.generatedArtifactChecks).toHaveLength(1);
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "poc_local_emit.js",
      language: "javascript",
      status: "valid",
    });
    expect(result.generatedArtifactChecks?.[0]?.contentHash).toBe(
      sha256('console.log("emitted ok");\n'),
    );
    expect(existsSync(join(helperRoot, "poc_local_emit.js"))).toBe(true);
  });
});

describe("documentVulnerability injected Windows backend declarations", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  // Injected Windows transport: declared paths follow the backend's own
  // command.platform (win32), not the host or the classic sandbox type.
  // The execution cwd mirrors the win32 workspace so relative declarations
  // resolve coherently.
  function windowsContext(
    overrides: { agentCwd?: string; fileWorkspaceRoot?: string } = {},
  ) {
    const ctx = makeToolContext(rootPath);
    ctx.agentCwd = overrides.agentCwd ?? "C:\\repo";
    ctx.fileWorkspaceRoot = overrides.fileWorkspaceRoot ?? "C:\\repo";
    const run = vi.fn<ToolBackends["command"]["run"]>(async function* () {
      yield { type: "stdout" as const, seq: 0, bytes: "ok" };
      yield { type: "end" as const, exitCode: 0, timedOut: false };
    });
    const readRaw = vi.fn(async (path: string) => ({
      success:
        !path.includes("/candidates/") && !path.includes("\\candidates\\"),
      notFound:
        path.includes("/candidates/") || path.includes("\\candidates\\"),
      error: "",
      content: 'console.log("emitted ok");\n',
      path,
    }));
    ctx.backends = {
      command: { platform: "windows", run },
      fs: {
        write: async (path: string) => ({ success: true, error: "", path }),
        readRaw,
      },
    } as unknown as ToolBackends;
    return { ctx, run, readRaw };
  }

  it("confines and checks declared artifacts with win32 paths through the injected backend", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, run, readRaw } = windowsContext();
    const input = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "poc_win_emit.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "win",
      messages: [],
    })) as DocumentToolResult & {
      generatedArtifactChecks?: Array<
        { path: string; language: string } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({ success: true });
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "poc_win_emit.js",
      language: "javascript",
      status: "valid",
    });
    // The declared path resolved win32 against the workspace root.
    expect(readRaw).toHaveBeenCalledWith("C:\\repo\\poc_win_emit.js");
    // The checker ran through the selected Windows program transport.
    const checkCall = run.mock.calls.find(
      ([, options]) => options?.envVars?.APEX_PROGRAM_FILE === "node",
    );
    expect(checkCall?.[0]).toMatch(/^powershell\.exe /);
    expect(checkCall?.[1]?.envVars?.APEX_PROGRAM_ARGS_0).toContain("--check");
    expect(checkCall?.[1]?.envVars?.APEX_PROGRAM_ARGS_0).toContain(
      "C:\\repo\\poc_win_emit.js",
    );
  });

  it("rejects a declared path that escapes the win32 workspace root before anything runs", async () => {
    const { ctx, run } = windowsContext();
    const input = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "..\\outside.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "win-escape",
      messages: [],
    })) as DocumentToolResult & { message?: string };

    expect(result).toMatchObject({ success: false });
    expect(result.message).toContain(
      "Generated executable declaration rejected",
    );
    expect(result.message).toContain("escapes");
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
    expect(run).not.toHaveBeenCalled();
  });

  it("resolves relative declarations from the win32 execution cwd into a differing helper workspace", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, run, readRaw } = windowsContext({
      agentCwd: "C:\\repo",
      fileWorkspaceRoot: "C:\\repo\\helper",
    });
    const input = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "helper\\file.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "win-cwd",
      messages: [],
    })) as DocumentToolResult & {
      generatedArtifactChecks?: Array<
        { path: string; language: string } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({ success: true });
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "helper\\file.js",
      status: "valid",
    });
    // Resolved from the execution cwd, then confined to the helper root.
    expect(readRaw).toHaveBeenCalledWith("C:\\repo\\helper\\file.js");
    const checkCall = run.mock.calls.find(
      ([, options]) => options?.envVars?.APEX_PROGRAM_FILE === "node",
    );
    expect(checkCall?.[1]?.envVars?.APEX_PROGRAM_ARGS_0).toContain(
      "C:\\repo\\helper\\file.js",
    );
  });

  it("accepts win32 dot-names inside the workspace while rejecting separator-anchored escapes", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, readRaw } = windowsContext();
    const positive = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "..hidden.js", language: "javascript" as const },
      ],
    };
    const positiveResult = (await documentVulnerability(ctx).execute?.(
      positive,
      { toolCallId: "win-dot", messages: [] },
    )) as DocumentToolResult;
    expect(positiveResult).toMatchObject({ success: true });
    expect(readRaw).toHaveBeenCalledWith("C:\\repo\\..hidden.js");

    const escaping = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "..\\outside.js", language: "javascript" as const },
      ],
    };
    const escapeResult = (await documentVulnerability(ctx).execute?.(escaping, {
      toolCallId: "win-escape",
      messages: [],
    })) as DocumentToolResult & { message?: string };
    expect(escapeResult).toMatchObject({ success: false });
    expect(escapeResult.message).toContain("escapes the file workspace");
  });
});

describe("documentVulnerability declared artifact resolution (execution cwd vs file workspace)", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  // Local harness where the PoC's execution cwd (the parent) differs from
  // the confined helper file workspace (a subdirectory of it).
  function cwdBoundaryContext() {
    const ctx = makeToolContext(rootPath);
    const parentDir = mkdtempSync(join(rootPath, "parent-"));
    const helperRoot = join(parentDir, "helper");
    mkdirSync(helperRoot, { recursive: true });
    ctx.agentCwd = parentDir;
    ctx.fileWorkspaceRoot = helperRoot;
    return { ctx, parentDir, helperRoot };
  }

  it("checks a declared emission found via the execution cwd inside the differing helper root", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const { ctx, helperRoot } = cwdBoundaryContext();
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "gen_cwd",
      pocContent: [
        "import os",
        'os.makedirs("helper", exist_ok=True)',
        'with open("helper/file.js", "w") as f:',
        '    f.write("console.log(" + chr(34) + "emitted ok" + chr(34) + ");")',
        "    f.write(chr(10))",
        'print("emitted")',
      ].join("\n"),
      generatedExecutableArtifacts: [
        { path: "helper/file.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "cwd-ok",
      messages: [],
    })) as DocumentToolResult & {
      syntaxCheck?: ScriptSyntaxResult;
      generatedArtifactChecks?: Array<
        { path: string; language: string } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({ success: true });
    // The retained wrapper was read through the artifact owner; the
    // declaration resolved from the execution cwd into the helper root.
    expect(result.syntaxCheck?.status).toBe("valid");
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "helper/file.js",
      language: "javascript",
      status: "valid",
    });
    expect(result.generatedArtifactChecks?.[0]?.contentHash).toBe(
      sha256('console.log("emitted ok");\n'),
    );
    expect(existsSync(join(helperRoot, "file.js"))).toBe(true);
  });

  it("fails clearly when a relative declaration lands outside the helper workspace, never inspecting another file", async () => {
    const { ctx, helperRoot } = cwdBoundaryContext();
    // Decoy at the workspace root that the old workspace-rooted resolution
    // would have silently checked instead of the emitted file.
    writeFileSync(join(helperRoot, "file.js"), 'console.log("decoy");\n');
    const input = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "file.js", language: "javascript" as const },
      ],
    };
    const argv = vi.spyOn(PerCommandShell.prototype, "executeArgv");
    try {
      const result = (await documentVulnerability(ctx).execute?.(input, {
        toolCallId: "cwd-escape",
        messages: [],
      })) as DocumentToolResult & {
        message?: string;
        generatedArtifactChecks?: unknown[];
      };

      expect(result).toMatchObject({ success: false });
      expect(result.message).toContain(
        "Generated executable declaration rejected",
      );
      expect(result.message).toContain("escapes the file workspace");
      expect(result.generatedArtifactChecks).toBeUndefined();
      expect(mockedJudgeFinding).not.toHaveBeenCalled();
      // Nothing was staged, checked or executed — the decoy was never read.
      expect(argv).not.toHaveBeenCalled();
    } finally {
      argv.mockRestore();
    }
  });

  it("accepts in-workspace dot-names while rejecting an actual parent escape", async () => {
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const ctx = makeToolContext(rootPath);
    ctx.fileWorkspaceRoot = rootPath;
    const input = {
      ...makeDocumentInput(),
      pocType: "python" as const,
      pocName: "gen_dots",
      pocContent: [
        'for name in ("..hidden.js", "...emit.js"):',
        '    with open(name, "w") as f:',
        '        f.write("console.log(1);")',
        "        f.write(chr(10))",
        'print("emitted")',
      ].join("\n"),
      generatedExecutableArtifacts: [
        { path: "..hidden.js", language: "javascript" as const },
        { path: "...emit.js", language: "javascript" as const },
      ],
    };

    const result = (await documentVulnerability(ctx).execute?.(input, {
      toolCallId: "dots",
      messages: [],
    })) as DocumentToolResult & {
      generatedArtifactChecks?: Array<
        { path: string; language: string } & ScriptSyntaxResult
      >;
    };

    expect(result).toMatchObject({ success: true });
    expect(result.generatedArtifactChecks).toHaveLength(2);
    expect(result.generatedArtifactChecks?.[0]).toMatchObject({
      path: "..hidden.js",
      status: "valid",
    });
    expect(result.generatedArtifactChecks?.[1]).toMatchObject({
      path: "...emit.js",
      status: "valid",
    });
    expect(result.generatedArtifactChecks?.[0]?.contentHash).toBe(
      sha256("console.log(1);\n"),
    );

    const escaping = {
      ...makeDocumentInput(),
      generatedExecutableArtifacts: [
        { path: "../outside.js", language: "javascript" as const },
      ],
    };
    const escapeResult = (await documentVulnerability(ctx).execute?.(escaping, {
      toolCallId: "dots-escape",
      messages: [],
    })) as DocumentToolResult & { message?: string };
    expect(escapeResult).toMatchObject({ success: false });
    expect(escapeResult.message).toContain("escapes the file workspace");
  });
});

describe("background vulnerability validation", () => {
  let rootPath: string;
  let jobs: BackgroundJobs;
  let eventBus: AgentEventBus;
  let onDocumented: ReturnType<
    typeof vi.fn<
      (event: AgentEventMap["background-finding-documented"]) => void
    >
  >;
  const verdict: FindingJudgeResult = {
    decision: "contradicted",
    findingType: "vulnerability",
    confidence: 0.95,
    reasoning: "The evidence does not establish the claimed impact.",
    concerns: ["Missing impact proof"],
    verificationSteps: [],
    toolEvidence: [],
    reproducedPoc: false,
    webResearchUsed: false,
    limitations: [],
  };
  const acceptedVerdict = makeAcceptedJudgeResult();
  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-bg-verdict-"));
    jobs = new BackgroundJobs();
    eventBus = new AgentEventBus();
    const parentBus = new AgentEventBus();
    AgentEventBus.attachChild(eventBus, parentBus, "worker-1");
    onDocumented = vi.fn();
    parentBus.on("background-finding-documented", onDocumented);
    mockedJudgeFinding.mockReset();
  });
  afterEach(async () => {
    await jobs.dispose();
    rmSync(rootPath, { recursive: true, force: true });
  });
  function context() {
    return { ...makeToolContext(rootPath), backgroundJobs: jobs, eventBus };
  }
  async function launch(ctx = context(), input = makeDocumentInput()) {
    return (await documentVulnerability(ctx).execute!(input, {
      toolCallId: "verdict-call",
      messages: [],
    })) as {
      jobId: string;
      status: string;
      success: boolean;
      judgeRejected?: boolean;
      error?: string;
    };
  }

  it("returns a receipt, releases the shell, and delivers a rejection once to its owner", async () => {
    let release!: (value: FindingJudgeResult) => void;
    mockedJudgeFinding.mockImplementation(
      (_input, ctx) =>
        new Promise((resolve) => {
          release = resolve;
          ctx.abortSignal?.addEventListener("abort", () => resolve(verdict), {
            once: true,
          });
        }),
    );
    const ctx = context();
    const receipt = await launch(ctx);
    expect(receipt.status).toBe("running");
    expect(receipt.judgeRejected).toBeUndefined();
    expect(onDocumented).not.toHaveBeenCalled();
    await vi.waitFor(() => expect(mockedJudgeFinding).toHaveBeenCalledOnce());
    const foreground = await executeCommand(ctx).execute!(
      { command: "printf independent-work", toolCallDescription: "foreground" },
      { toolCallId: "other", messages: [] },
    );
    expect(foreground).toMatchObject({
      stdout: "independent-work",
      success: true,
    });
    expect(jobs.hasPending).toBe(true);
    expect(await jobs.notifications(false)).toEqual([]);
    release(verdict);
    const notices = await jobs.notifications(true, ctx);
    expect(notices).toEqual([
      expect.objectContaining({
        origin: "background-command",
        from: { jobId: receipt.jobId, toolName: "document_vulnerability" },
      }),
    ]);
    expect(JSON.stringify(notices)).toContain(verdict.reasoning);
    expect(jobs.status(receipt.jobId)).toMatchObject({
      judgeRejected: true,
      status: "completed",
    });
    expect(await jobs.notifications(false)).toEqual([]);
    expect(jobs.hasPending).toBe(false);
    expect(readdirSync(ctx.session.findingsPath)).toEqual([]);
    expect(onDocumented).not.toHaveBeenCalled();
  });

  it("persists accepted findings before announcing completion", async () => {
    const progress: string[] = [];
    jobs = new BackgroundJobs((state) => {
      if (state.status === "running") progress.push(state.stdout);
    });
    mockedJudgeFinding.mockResolvedValue({
      ...acceptedVerdict,
      reasoning: "Confirmed",
    });
    const ctx = context();
    const receipt = await launch(ctx);
    expect(onDocumented).not.toHaveBeenCalled();
    onDocumented.mockImplementation(({ output }) => {
      expect(existsSync(output.filepath)).toBe(true);
    });
    const notices = await jobs.notifications(true, ctx);
    expect(jobs.status(receipt.jobId)).toMatchObject({
      success: true,
      status: "completed",
    });
    expect(String(notices[0].text)).toContain('"finding"');
    expect(onDocumented).toHaveBeenCalledExactlyOnceWith({
      toolCallId: "verdict-call",
      sessionId: "worker-1",
      subagentId: "worker-1",
      output: {
        success: true,
        filepath: expect.stringContaining(receipt.jobId),
        finding: expect.objectContaining({
          title: makeDocumentInput().title,
          judge: expect.objectContaining({
            findingType: "vulnerability",
          }),
        }),
      },
    });
    expect(progress).toContain("Running proof of concept…");
    expect(progress).toContain(
      "Finding Judge accepted the finding. Calculating CVSS severity…",
    );
    expect(progress).toContain("Validation complete. Saving finding…");
    expect(
      readdirSync(ctx.session.findingsPath).some((name) =>
        name.endsWith(".json"),
      ),
    ).toBe(true);
  });

  it("preserves the documented result if a completion subscriber throws", async () => {
    mockedJudgeFinding.mockResolvedValue(acceptedVerdict);
    onDocumented.mockImplementationOnce(() => {
      throw new Error("subscriber failed");
    });
    const ctx = context();
    const receipt = await launch(ctx);
    await jobs.notifications(true, ctx);

    expect(jobs.status(receipt.jobId)).toMatchObject({
      success: true,
      status: "completed",
      finding: expect.objectContaining({ title: makeDocumentInput().title }),
    });
    expect(onDocumented).toHaveBeenCalledTimes(1);
  });

  it("propagates cancellation to the judge without persisting a finding", async () => {
    let judgeSignal: AbortSignal | undefined;
    mockedJudgeFinding.mockImplementation(
      (_input, ctx) =>
        new Promise((resolve) => {
          judgeSignal = ctx.abortSignal;
          ctx.abortSignal!.addEventListener(
            "abort",
            () => resolve(acceptedVerdict),
            { once: true },
          );
        }),
    );
    const ctx = context();
    const receipt = await launch(ctx);
    await vi.waitFor(() => expect(judgeSignal).toBeDefined());
    expect(await jobs.cancel(receipt.jobId)).toMatchObject({
      success: false,
      cancelled: true,
    });
    expect(judgeSignal?.aborted).toBe(true);
    expect(readdirSync(ctx.session.findingsPath)).toEqual([]);
    expect(onDocumented).not.toHaveBeenCalled();
  });

  it("does not publish a confirmed informational note", async () => {
    mockedJudgeFinding.mockResolvedValue({
      ...verdict,
      decision: "confirmed",
      findingType: "informational",
    });
    const ctx = context();
    const receipt = await launch(ctx);
    await jobs.notifications(true, ctx);

    expect(jobs.status(receipt.jobId)).toMatchObject({
      success: false,
      status: "completed",
    });
    expect(readdirSync(ctx.session.findingsPath)).toEqual([]);
    expect(onDocumented).not.toHaveBeenCalled();
  });

  it("collects the title of a documented vulnerability but not an informational note", async () => {
    for (const [findingType, expected] of [
      ["vulnerability", ["Collected title"]],
      ["informational", []],
    ] as const) {
      mockedJudgeFinding.mockResolvedValue({
        ...(findingType === "vulnerability" ? acceptedVerdict : verdict),
        decision: "confirmed",
        findingType,
      });
      const documentedFindingTitles = new Set<string>();
      const ctx = { ...context(), documentedFindingTitles };
      const receipt = await launch(ctx, {
        ...makeDocumentInput(),
        title: " Collected title ",
      });
      await jobs.notifications(true, ctx);
      expect(jobs.status(receipt.jobId)).toMatchObject({
        success: findingType === "vulnerability",
      });
      expect([...documentedFindingTitles]).toEqual(expected);
    }
  });

  it("does not turn cancelled scoring into an accepted fallback finding", async () => {
    mockedJudgeFinding.mockResolvedValue(acceptedVerdict);
    let scoringSignal: AbortSignal | undefined;
    mockedScoreFindingWithCVSS.mockImplementationOnce(
      (_input, _model, _auth, signal) =>
        new Promise((_resolve, reject) => {
          scoringSignal = signal;
          signal!.addEventListener(
            "abort",
            () => reject(new Error("cancelled")),
            { once: true },
          );
        }),
    );
    const ctx = context();
    const receipt = await launch(ctx, {
      ...makeDocumentInput(),
      evidence: "cancelled-evidence".repeat(2000),
    });
    await vi.waitFor(() => expect(scoringSignal).toBeDefined());
    await jobs.cancel(receipt.jobId);
    expect(readdirSync(ctx.session.findingsPath)).toEqual([]);
    expect(readdirSync(ctx.session.pocsPath)).toEqual([]);
  });

  it("rolls back a cancelled partial report before removing its evidence", async () => {
    mockedJudgeFinding.mockResolvedValue(acceptedVerdict);
    const controller = new AbortController();
    const ctx = context();
    ctx.abortSignal = controller.signal;
    const existingName = `${new Date().toISOString().split("T")[0]}-exposed-admin-data`;
    const existing = join(ctx.session.findingsPath, `${existingName}.json`);
    const existingMarkdown = join(
      ctx.session.findingsPath,
      `${existingName}.md`,
    );
    writeFileSync(existing, "existing finding");
    writeFileSync(existingMarkdown, "existing report");
    const unregister = vi.fn(async () => {});
    ctx.findingsRegistry = {
      isDuplicate: () => ({ duplicate: false }),
      register: async () => ({ duplicate: false }),
      unregister,
    } as unknown as typeof ctx.findingsRegistry;
    const resolve = artifactBackends.resolveArtifactFs;
    const spy = vi
      .spyOn(artifactBackends, "resolveArtifactFs")
      .mockImplementation((owner, options) => {
        const fs = resolve(owner, options);
        return {
          ...fs,
          write: async (...args) => {
            const result = await fs.write(...args);
            if (
              args[0].startsWith(ctx.session.findingsPath) &&
              args[0].endsWith(".json")
            )
              controller.abort();
            return result;
          },
        };
      });
    try {
      const receipt = await launch(ctx, {
        ...makeDocumentInput(),
        evidence: "long capture".repeat(2000),
      });
      await jobs.notifications(true);
      expect(controller.signal.aborted).toBe(true);
      expect(jobs.status(receipt.jobId).success).toBe(false);
      expect(unregister).toHaveBeenCalledOnce();
      expect(readdirSync(ctx.session.findingsPath).sort()).toEqual([
        `${existingName}.json`,
        `${existingName}.md`,
      ]);
      expect(readFileSync(existing, "utf8")).toBe("existing finding");
      expect(readFileSync(existingMarkdown, "utf8")).toBe("existing report");
      expect(readdirSync(ctx.session.pocsPath)).toEqual([]);
    } finally {
      spy.mockRestore();
    }
  });

  it("keeps concurrently judged proofs with the same name separate", async () => {
    const paths: string[] = [];
    const releases: Array<(value: FindingJudgeResult) => void> = [];
    mockedJudgeFinding.mockImplementation((input, ctx) => {
      paths.push(input.pocPath!);
      return new Promise((resolve) => {
        releases.push(resolve);
        ctx.abortSignal?.addEventListener("abort", () => resolve(verdict), {
          once: true,
        });
      });
    });
    const ctx = context();
    const first = await launch(ctx);
    const second = await launch(ctx);
    await vi.waitFor(() => expect(paths).toHaveLength(2));
    expect(paths.some((path) => path.includes(first.jobId))).toBe(true);
    expect(paths.some((path) => path.includes(second.jobId))).toBe(true);
    expect(new Set(paths).size).toBe(2);
    releases[0](verdict);
    await jobs.notifications(true);
    expect(existsSync(join(rootPath, paths[1]))).toBe(true);
    releases[1](verdict);
    await jobs.notifications(true);
  });

  it("passes configured environment variables to background proofs", async () => {
    mockedJudgeFinding.mockResolvedValue(verdict);
    const ctx = context();
    ctx.environmentVariables = { APEX_TEST_PROOF_TOKEN: "configured-value" };
    const receipt = await launch(ctx, {
      ...makeDocumentInput(),
      pocContent:
        'test "$APEX_TEST_PROOF_TOKEN" = "configured-value" && printf confirmed',
    });
    await jobs.notifications(true);
    expect(jobs.status(receipt.jobId)).toMatchObject({ judgeRejected: true });
    expect(mockedJudgeFinding.mock.calls[0][0].pocOutput?.stdout).toBe(
      "confirmed",
    );
  });

  it("isolates long evidence until concurrent submissions finish deduplication", async () => {
    mockedJudgeFinding.mockResolvedValue(acceptedVerdict);
    const score = await mockedScoreFindingWithCVSS(
      {} as never,
      "test-model" as never,
    );
    const releases = new Map<string, () => void>();
    const scoreLater = (input: Parameters<typeof scoreFindingWithCVSS>[0]) =>
      new Promise<typeof score>((resolve) => {
        releases.set(input.finding.evidence.slice(0, 1), () => resolve(score));
      });
    mockedScoreFindingWithCVSS
      .mockImplementationOnce(scoreLater)
      .mockImplementationOnce(scoreLater);
    const ctx = context();
    let registered = false;
    ctx.findingsRegistry = {
      isDuplicate: () => ({ duplicate: false }),
      register: async () => {
        const duplicate = registered;
        registered = true;
        return { duplicate, matchType: "exact" };
      },
    } as unknown as typeof ctx.findingsRegistry;
    const first = await launch(ctx, {
      ...makeDocumentInput(),
      evidence: "A".repeat(21000),
    });
    const second = await launch(ctx, {
      ...makeDocumentInput(),
      evidence: "B".repeat(21000),
    });
    await vi.waitFor(() => expect(releases.size).toBe(2));
    releases.get("A")!();
    await jobs.notifications(true);
    releases.get("B")!();
    await jobs.notifications(true);
    expect(jobs.status(first.jobId).success).toBe(true);
    expect(jobs.status(second.jobId).duplicate).toBe(true);
    const finding = jobs.status(first.jobId).finding as {
      evidenceFiles: Array<{ path: string; type: string }>;
    };
    const evidence = finding.evidenceFiles.find(
      (file) => file.type === "raw-evidence",
    )!;
    expect(readFileSync(join(rootPath, evidence.path), "utf8")).toContain(
      "A".repeat(21000),
    );
    expect(
      readdirSync(ctx.session.findingsPath).filter((name) =>
        name.endsWith("-evidence.txt"),
      ),
    ).toEqual([evidence.path.split("/").at(-1)]);
    expect(
      readdirSync(ctx.session.pocsPath).every(
        (name) => !name.includes(second.jobId),
      ),
    ).toBe(true);
  });

  it("delivers PoC failure without invoking the judge", async () => {
    const receipt = await launch(context(), {
      ...makeDocumentInput(),
      pocContent: "exit 7",
    });
    await jobs.notifications(true);
    expect(jobs.status(receipt.jobId)).toMatchObject({
      success: false,
      pocFailed: true,
      exitCode: 7,
    });
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });

  it("preserves synchronous opt-out and rejects explicit background without an owner", async () => {
    mockedJudgeFinding.mockResolvedValue(verdict);
    const sync = await documentVulnerability(context()).execute!(
      { ...makeDocumentInput(), background: false },
      { toolCallId: "sync", messages: [] },
    );
    expect(sync).toMatchObject({ judgeRejected: true });
    expect(jobs.hasPending).toBe(false);
    const unsupported = await documentVulnerability(makeToolContext(rootPath))
      .execute!(
      { ...makeDocumentInput(), background: true },
      { toolCallId: "unsupported", messages: [] },
    );
    expect(unsupported).toMatchObject({
      success: false,
      error: expect.stringContaining("local, unrecorded"),
    });
    expect(mockedJudgeFinding).toHaveBeenCalledOnce();
  });
});

// A PoC runs in a fresh shell, so a session that only the browser holds
// (SSO, MFA) must be handed to it at run time.
describe("documentVulnerability browser session handoff", () => {
  const SESSION_COOKIE = "sid=live-rotated-session-value";
  let rootPath: string;
  let server: ReturnType<typeof createServer>;
  let origin: string;

  beforeEach(async () => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-finding-"));
    mockedJudgeFinding.mockReset();
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    server = createServer((req, res) => {
      const authed = req.headers.cookie === SESSION_COOKIE;
      res.writeHead(authed ? 200 : 401, { "Content-Type": "text/plain" });
      res.end(
        authed
          ? `other tenant invoice for ${req.headers.cookie}`
          : "Unauthorized",
      );
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterEach(async () => {
    await new Promise((resolve) => server.close(resolve));
    rmSync(rootPath, { recursive: true, force: true });
  });

  function browserCtx(
    getCookies: ToolBackends["browser"]["getCookies"],
  ): Parameters<typeof documentVulnerability>[0] {
    const ctx = makeToolContext(rootPath);
    ctx.target = origin;
    ctx.session.targets = [origin];
    ctx.backends = {
      ...LocalBackends(ctx),
      browser: { getCookies },
    } as unknown as ToolBackends;
    return ctx;
  }

  const liveCookies: ToolBackends["browser"]["getCookies"] = async () => ({
    success: true,
    cookies: [
      {
        name: "sid",
        value: "live-rotated-session-value",
        domain: "127.0.0.1",
        path: "/",
        httpOnly: true,
        secure: false,
      },
    ],
  });

  function idorInput(headers?: Record<string, string>) {
    return {
      ...makeDocumentInput(),
      endpoint: `${origin}/invoices/2`,
      pocName: "idor_invoice",
      pocType: "http" as const,
      pocContent: undefined,
      pocRequests: [
        {
          method: "GET",
          url: `${origin}/invoices/2`,
          headers,
          expectStatus: 200,
          expectBodyContains: "other tenant invoice",
        },
      ],
    };
  }

  it("runs an http PoC with the browser's current cookies and gives the judge the same session", async () => {
    const getCookies = vi.fn(liveCookies);
    const ctx = browserCtx(getCookies);
    // A second in-scope host: its cookies stay out of this finding's PoC.
    ctx.session.targets = [origin, "http://localhost:1"];
    ctx.environmentVariables = { API_TOKEN: "configured" };

    const result = (await documentVulnerability(ctx).execute?.(
      { ...idorInput({ Cookie: "$BROWSER_COOKIE" }), useBrowserSession: true },
      { toolCallId: "browser-session", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({ success: true });
    expect(getCookies).toHaveBeenCalledWith({
      urls: [`${origin}/invoices/2`, `${origin}/`],
    });
    const [judgeInput, judgeCtx] = mockedJudgeFinding.mock.calls[0] ?? [];
    expect(judgeInput?.pocEnvironment).toEqual(["BROWSER_COOKIE"]);
    expect(judgeCtx?.environmentVariables).toEqual({
      API_TOKEN: "configured",
      BROWSER_COOKIE: SESSION_COOKIE,
    });
    expect(judgeCtx?.secretValues).toContain("live-rotated-session-value");
    // The cookie reaches the PoC only through the environment.
    expect(judgeInput?.pocScript).toContain("BROWSER_COOKIE");
    expect(JSON.stringify(judgeInput)).not.toContain(
      "live-rotated-session-value",
    );
    expect(judgeInput?.pocOutput.stdout).toContain("[REDACTED]");
  });

  it("runs a bash PoC with BROWSER_COOKIE in its environment", async () => {
    const ctx = browserCtx(liveCookies);

    const result = (await documentVulnerability(ctx).execute?.(
      {
        ...makeDocumentInput(),
        endpoint: `${origin}/invoices/2`,
        pocName: "idor_bash",
        pocContent: `curl -sf -H "Cookie: $BROWSER_COOKIE" ${origin}/invoices/2 | grep -q "other tenant invoice"`,
        useBrowserSession: true,
      },
      { toolCallId: "browser-session-bash", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({ success: true });
  });

  it("points a PoC that fails authentication at useBrowserSession", async () => {
    const getCookies = vi.fn(liveCookies);
    const ctx = browserCtx(getCookies);

    const result = (await documentVulnerability(ctx).execute?.(idorInput(), {
      toolCallId: "no-session",
      messages: [],
    })) as DocumentToolResult & { pocFailed?: boolean; message?: string };

    expect(result).toMatchObject({ success: false, pocFailed: true });
    expect(result.message).toContain("useBrowserSession");
    expect(getCookies).not.toHaveBeenCalled();
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });

  it("rejects useBrowserSession when the browser holds no cookies for the target", async () => {
    const ctx = browserCtx(async () => ({ success: true, cookies: [] }));

    const result = (await documentVulnerability(ctx).execute?.(
      { ...idorInput({ Cookie: "$BROWSER_COOKIE" }), useBrowserSession: true },
      { toolCallId: "no-cookies", messages: [] },
    )) as DocumentToolResult;

    expect(result).toMatchObject({
      success: false,
      error: expect.stringContaining("found no browser cookies"),
    });
    expect(mockedJudgeFinding).not.toHaveBeenCalled();
  });
});

describe("documentVulnerability verification decisions", () => {
  let rootPath: string;

  beforeEach(() => {
    rootPath = mkdtempSync(join(tmpdir(), "apex-document-decision-"));
    mockedJudgeFinding.mockReset();
  });

  afterEach(() => {
    rmSync(rootPath, { recursive: true, force: true });
  });

  function inconclusive(
    unavailableReason:
      | "judge-timeout"
      | "authentication-lost"
      | "control-absent"
      | "observation-not-independent",
  ): FindingJudgeResult {
    return {
      decision: "inconclusive",
      unavailableReason,
      findingType: "vulnerability",
      confidence: 0.3,
      reasoning: `Verification stopped: ${unavailableReason}.`,
      concerns: [],
      verificationSteps: [],
      toolEvidence: [],
      reproducedPoc: false,
      webResearchUsed: false,
      limitations: [],
    };
  }

  const contradicted: FindingJudgeResult = {
    decision: "contradicted",
    observation: '{"error":"forbidden: session required"}',
    findingType: "expected-behavior",
    confidence: 0.9,
    reasoning: "The endpoint refused the unauthenticated request.",
    concerns: ["The endpoint requires a session."],
    verificationSteps: ["Requested /admin without a session."],
    toolEvidence: ['{"error":"forbidden: session required"}'],
    reproducedPoc: false,
    webResearchUsed: false,
    limitations: [],
  };

  async function document(
    ctx: ReturnType<typeof makeToolContext>,
    overrides: Partial<ReturnType<typeof makeDocumentInput>> & {
      candidateId?: string;
      targetId?: string;
    } = {},
    toolCallId = "test",
  ) {
    return (await documentVulnerability(ctx).execute?.(
      { ...makeDocumentInput(), ...overrides },
      { toolCallId, messages: [] },
    )) as DocumentToolResult & CandidateFields;
  }

  it.each([
    "judge-timeout",
    "authentication-lost",
    "control-absent",
  ] as const)("keeps a %s claim unverified, not rejected", async (reason) => {
    mockedJudgeFinding.mockResolvedValue(inconclusive(reason));
    const ctx = makeToolContext(rootPath);

    const result = await document(ctx);

    expect(result).toMatchObject({
      success: false,
      verificationInconclusive: true,
      unavailableReason: reason,
      title: makeDocumentInput().title,
      endpoint: makeDocumentInput().endpoint,
    });
    expect(result.judgeRejected).toBeUndefined();
    expect(findingFiles(rootPath)).toEqual([]);
    const candidate = readCandidateFile(rootPath, result.candidateId ?? "");
    expect(candidate).toMatchObject({
      status: "inconclusive",
      attempts: [{ decision: "inconclusive", unavailableReason: reason }],
    });
    expect(
      candidate.pocPath && existsSync(join(rootPath, candidate.pocPath)),
    ).toBe(true);
  });

  it("keeps a claim unverified when the judge stops at its time budget", async () => {
    const ctx = {
      ...makeToolContext(rootPath),
      subagentSpawner: {
        spawn: async () =>
          childDeadlineResult({
            agent: "finding-judge",
            deadline: { timeMinutes: 10, onDeadline: "wrap-up" },
            graceMs: 0,
            cancelledToolCalls: 1,
          }),
      },
    } as unknown as Parameters<typeof documentVulnerability>[0];

    const result = await document(ctx);

    expect(result).toMatchObject({
      success: false,
      verificationInconclusive: true,
      decision: "inconclusive",
      unavailableReason: "judge-timeout",
    });
    expect(result.judgeRejected).toBeUndefined();
    expect(findingFiles(rootPath)).toEqual([]);
  });

  it("rejects a contradicted claim with the observation that contradicted it", async () => {
    mockedJudgeFinding.mockResolvedValue(contradicted);
    const ctx = makeToolContext(rootPath);

    const result = await document(ctx);

    expect(result).toMatchObject({
      success: false,
      judgeRejected: true,
      decision: "contradicted",
      judgeObservation: '{"error":"forbidden: session required"}',
    });
    expect(result.verificationInconclusive).toBeUndefined();
    expect(existsSync(join(rootPath, "candidates"))).toBe(false);
  });

  it("does not ask the worker to retry an unchanged ungrounded candidate", async () => {
    mockedJudgeFinding.mockResolvedValue(
      inconclusive("observation-not-independent"),
    );
    const result = await document(makeToolContext(rootPath));
    expect(result).toMatchObject({
      verificationInconclusive: true,
      message: expect.stringContaining(
        "Do not retry this unchanged candidate.",
      ),
    });
    expect(result.message).not.toContain("Resolve the cause");
  });

  it("preserves a candidate's saved PoC when a same-name retry fails", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx);
    const candidateId = first.candidateId ?? "";
    const candidate = readCandidateFile(rootPath, candidateId);
    const pocPath = join(rootPath, candidate.pocPath ?? "");
    const saved = readFileSync(pocPath, "utf8");
    const files = readdirSync(ctx.session.pocsPath);

    const retry = await document(ctx, {
      candidateId,
      pocContent: 'echo "retry failed"\nexit 1',
    });

    expect(retry).toMatchObject({ success: false, pocFailed: true });
    expect(readCandidateFile(rootPath, candidateId)).toEqual(candidate);
    expect(readFileSync(pocPath, "utf8")).toBe(saved);
    expect(readdirSync(ctx.session.pocsPath)).toEqual(files);
  });

  it.each([
    "throws",
    "returns",
  ] as const)("does not save a candidate and cleans up when a cancelled judge %s", async (behavior) => {
    const ctx = makeToolContext(rootPath);
    const controller = new AbortController();
    ctx.abortSignal = controller.signal;
    mockedJudgeFinding.mockImplementationOnce(async () => {
      controller.abort(new DOMException("Judge cancelled", "AbortError"));
      if (behavior === "throws") throw controller.signal.reason;
      return inconclusive("judge-timeout");
    });

    const result = await document(ctx);

    expect(result).toMatchObject({ success: false, error: "Judge cancelled" });
    expect(result.candidateId).toBeUndefined();
    expect(existsSync(join(rootPath, "candidates"))).toBe(false);
    expect(readdirSync(ctx.session.pocsPath)).toEqual([]);
  });

  it("settles a later verification on the same candidate without a duplicate finding", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValueOnce(
      inconclusive("authentication-lost"),
    );
    const first = await document(ctx);
    const candidateId = first.candidateId ?? "";
    expect(candidateId).toMatch(/^[a-f0-9]{16}$/);
    const oldPoc = join(rootPath, first.pocPath ?? "");

    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());
    const settled = await document(ctx, { candidateId });
    expect(settled).toMatchObject({
      success: true,
      decision: "confirmed",
      candidateId,
    });
    expect(findingFiles(rootPath)).toHaveLength(1);
    const candidate = readCandidateFile(rootPath, candidateId);
    expect(candidate.status).toBe("confirmed");
    expect(candidate.findingId).toBeTruthy();
    expect(existsSync(oldPoc)).toBe(true);
    expect(existsSync(`${oldPoc}.output.json`)).toBe(true);
    expect(readdirSync(ctx.session.pocsPath)).toHaveLength(4);
    expect(candidate.attempts.map((attempt) => attempt.decision)).toEqual([
      "inconclusive",
      "confirmed",
    ]);

    const again = await document(ctx, { candidateId });
    expect(again).toMatchObject({
      success: false,
      duplicate: true,
      matchedFinding: candidate.findingId,
    });
    expect(mockedJudgeFinding).toHaveBeenCalledTimes(2);
    expect(findingFiles(rootPath)).toHaveLength(1);
    const summary = readFileSync(join(rootPath, "findings-summary.md"), "utf8");
    expect(summary.split(`findings/${candidate.findingId}.md`).length - 1).toBe(
      1,
    );
  });

  it("preserves a saved finding's PoC and output when a same-name submission is cancelled", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());
    expect(await document(ctx)).toMatchObject({ success: true });
    const readPocs = () =>
      readdirSync(ctx.session.pocsPath)
        .sort()
        .map((file) => [
          file,
          readFileSync(join(ctx.session.pocsPath, file), "utf8"),
        ]);
    const saved = readPocs();
    expect(saved).toHaveLength(2);

    const controller = new AbortController();
    ctx.abortSignal = controller.signal;
    mockedJudgeFinding.mockImplementationOnce(async () => {
      controller.abort(new DOMException("Judge cancelled", "AbortError"));
      return inconclusive("judge-timeout");
    });

    expect(
      await document(ctx, { pocContent: 'echo "another submission"' }),
    ).toMatchObject({ success: false, error: "Judge cancelled" });
    expect(readPocs()).toEqual(saved);
  });

  it("preserves the earlier report when a same-title foreground save aborts", async () => {
    const base = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const first = await document(base);
    expect(first.success).toBe(true);
    const files = readdirSync(base.session.findingsPath).sort();
    const before = files.map((file) =>
      readFileSync(join(base.session.findingsPath, file), "utf8"),
    );
    const controller = new AbortController();
    const local = LocalBackends(base);
    const write = local.fs.write;
    vi.spyOn(local.fs, "write").mockImplementation(
      async (path, content, options) => {
        controller.signal.throwIfAborted();
        const result = await write(path, content, options);
        if (
          path.startsWith(base.session.findingsPath) &&
          path.endsWith(".json")
        )
          controller.abort(new Error("save cancelled"));
        return result;
      },
    );
    const ctx = {
      ...base,
      abortSignal: controller.signal,
      backends: local,
    };
    expect(await document(ctx)).toMatchObject({ success: false });
    expect(readdirSync(base.session.findingsPath).sort()).toEqual(files);
    expect(
      files.map((file) =>
        readFileSync(join(base.session.findingsPath, file), "utf8"),
      ),
    ).toEqual(before);
  });

  it("reports the original durable write path when a tool call replays on another date", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const receipts = new Map<
      number,
      Awaited<ReturnType<typeof local.fs.write>>
    >();
    const reads = new Map<
      number,
      Awaited<ReturnType<typeof local.fs.readRaw>>
    >();
    let index = 0;
    let readIndex = 0;
    const ctx = {
      ...base,
      backends: {
        ...local,
        fs: {
          ...local.fs,
          async readRaw(path: string) {
            const key = readIndex++;
            const saved = reads.get(key);
            if (saved) return saved;
            const result = await local.fs.readRaw(path);
            reads.set(key, result);
            return result;
          },
          async write(...args: Parameters<typeof local.fs.write>) {
            const key = index++;
            const saved = receipts.get(key);
            if (saved) return saved;
            const result = await local.fs.write(...args);
            receipts.set(key, result);
            return result;
          },
        },
      },
    };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const now = vi.spyOn(Date.prototype, "toISOString");
    try {
      now.mockReturnValue("2026-12-17T23:59:59.000Z");
      const first = await document(ctx);
      expect(first.success).toBe(true);
      index = 0;
      readIndex = 0;
      now.mockReturnValue("2026-12-18T00:00:01.000Z");
      const replay = await document(ctx);
      expect(replay).toMatchObject({ success: true, filepath: first.filepath });
      expect(existsSync(replay.filepath ?? "")).toBe(true);
      expect(findingFiles(rootPath)).toHaveLength(1);
    } finally {
      now.mockRestore();
    }
  });

  it("settles an inconclusive candidate as contradicted on a later verification", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx);

    mockedJudgeFinding.mockResolvedValueOnce(contradicted);
    const settled = await document(ctx, { candidateId: first.candidateId });

    expect(settled).toMatchObject({
      judgeRejected: true,
      decision: "contradicted",
      candidateId: first.candidateId,
    });
    const candidate = readCandidateFile(rootPath, first.candidateId ?? "");
    expect(candidate.status).toBe("contradicted");
    expect(candidate.pocPath).toBeUndefined();
    const kept = posix.basename(first.pocPath ?? "");
    expect(readdirSync(ctx.session.pocsPath).sort()).toEqual([
      kept,
      `${kept}.output.json`,
    ]);
    expect(findingFiles(rootPath)).toEqual([]);
  });

  it.each([
    "admin_data",
    "!",
  ])("keeps the superseded PoC and output for the run after an inconclusive retry of %s", async (pocName) => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx, { pocName });
    const second = await document(ctx, {
      candidateId: first.candidateId,
      pocName,
    });

    expect(second.pocPath).not.toBe(first.pocPath);
    expect(readCandidateFile(rootPath, first.candidateId ?? "").pocPath).toBe(
      second.pocPath,
    );
    const kept = [first.pocPath, second.pocPath].flatMap((path) => {
      const filename = posix.basename(path ?? "");
      return [filename, `${filename}.output.json`];
    });
    expect(readdirSync(ctx.session.pocsPath).sort()).toEqual(kept.sort());
  });

  it("preserves the prior candidate and output when the new sidecar fails", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const write = vi.spyOn(local.fs, "write");
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx);
    const id = first.candidateId ?? "";
    const saved = readCandidateFile(rootPath, id);
    const previousFiles = readdirSync(ctx.session.pocsPath).sort();
    write.mockImplementation((path, content, options) =>
      path.endsWith(".output.json")
        ? Promise.resolve({
            success: false,
            error: "sidecar unavailable",
            path,
          })
        : LocalBackends(base).fs.write(path, content, options),
    );

    expect(await document(ctx, { candidateId: id }, "retry")).toMatchObject({
      success: false,
      error: "sidecar unavailable",
    });
    expect(readCandidateFile(rootPath, id)).toEqual(saved);
    expect(readdirSync(ctx.session.pocsPath).sort()).toEqual(previousFiles);
  });

  it("does not link a preexisting output sidecar to a new report", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const oldOutput = join(
      ctx.session.pocsPath,
      "poc_admin_data.sh.output.json",
    );
    writeFileSync(oldOutput, "output from a previous attempt");

    const result = await document(ctx);

    expect(result.success).toBe(true);
    expect(result.finding).not.toHaveProperty("evidenceFiles");
    expect(readFileSync(oldOutput, "utf8")).toBe(
      "output from a previous attempt",
    );
  });

  it("removes the replacement PoC when foreground candidate metadata fails", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const originalWrite = local.fs.write;
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx);
    const id = first.candidateId ?? "";
    const saved = readCandidateFile(rootPath, id);
    const files = readdirSync(ctx.session.pocsPath).sort();
    vi.spyOn(local.fs, "write").mockImplementation((path, content, options) =>
      path.endsWith(`/candidates/${id}.json`)
        ? Promise.resolve({
            success: false,
            error: "metadata unavailable",
            path,
          })
        : originalWrite(path, content, options),
    );

    expect(await document(ctx, { candidateId: id })).toMatchObject({
      success: false,
      error: "metadata unavailable",
    });
    expect(readCandidateFile(rootPath, id)).toEqual(saved);
    expect(readdirSync(ctx.session.pocsPath).sort()).toEqual(files);
  });

  it("rejects a candidate update after an intervening edit", async () => {
    const base = makeToolContext(rootPath);
    const backends = LocalBackends(base);
    const ctx = { ...base, backends };
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx);
    const path = join(rootPath, "candidates", `${first.candidateId}.json`);
    const original = readFileSync(path, "utf8");
    const edited = `${original}\n`;
    mockedJudgeFinding.mockImplementationOnce(async () => {
      writeFileSync(path, edited);
      return inconclusive("authentication-lost");
    });
    expect(
      await document(ctx, { candidateId: first.candidateId }, "separate-call"),
    ).toMatchObject({
      success: false,
      error: expect.stringContaining("File changed since it was read"),
    });
    expect(readFileSync(path, "utf8")).toBe(edited);
  });

  it("returns the saved report when updating the candidate fails", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const originalWrite = local.fs.write;
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx);
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    vi.spyOn(local.fs, "write").mockImplementation((path, content, options) =>
      path.endsWith(`/candidates/${first.candidateId}.json`)
        ? Promise.resolve({
            success: false,
            error: "metadata unavailable",
            path,
          })
        : originalWrite(path, content, options),
    );
    const result = await document(ctx, { candidateId: first.candidateId });
    expect(result).toMatchObject({
      success: true,
      candidateUpdateWarning: expect.stringContaining("candidate record"),
    });
    expect(existsSync(result.filepath ?? "")).toBe(true);
  });

  it.each([
    inconclusive("control-absent"),
    contradicted,
  ])("redacts the foreground and expanded details of a $decision verdict", async (verdict) => {
    const secret = "synthetic-secret-value";
    const ctx = { ...makeToolContext(rootPath), secretValues: [secret] };
    mockedJudgeFinding.mockResolvedValue({
      ...verdict,
      reasoning: `Saw ${secret} in the response.`,
      concerns: [`Do not expose ${secret}.`],
    });
    const result = await document(ctx);
    expect(result).toMatchObject({
      decision: verdict.decision,
      judgeReasoning: expect.stringContaining("[REDACTED]"),
      message: expect.stringContaining("[REDACTED]"),
    });
    expect(JSON.stringify(result)).not.toContain(secret);
    const expanded = getResultSummary(result, "document_vulnerability");
    expect(expanded?.fullText).toContain("[REDACTED]");
    expect(expanded?.fullText).not.toContain(secret);
  });

  it("redacts known secrets from the serialized candidate and PoC description", async () => {
    const sessionSecret = "synthetic-cookie-value";
    const ctx = {
      ...makeToolContext(rootPath),
      target: "https://example.com/?token=synthetic-secret-value",
      secretValues: ["synthetic-secret-value"],
    };
    const local = LocalBackends(ctx);
    ctx.backends = {
      ...local,
      browser: {
        ...local.browser,
        getCookies: async () => ({
          success: true,
          cookies: [
            {
              name: "sid",
              value: sessionSecret,
              domain: "example.com",
              path: "/",
              httpOnly: true,
              secure: true,
            },
          ],
        }),
      },
    };
    mockedJudgeFinding.mockResolvedValue({
      ...inconclusive("control-absent"),
      reasoning: `Saw synthetic-secret-value and ${sessionSecret} in the response.`,
      observation: `token=synthetic-secret-value, sid=${sessionSecret}`,
    });
    const input = {
      title: `Finding ${sessionSecret} synthetic-secret-value`,
      endpoint: "/example?token=synthetic-secret-value",
      pocName: "leak_synthetic-secret-value",
      vulnerabilityClass: "class synthetic-secret-value",
      pocDescription: `Description synthetic-secret-value and ${sessionSecret}`,
      useBrowserSession: true,
    } as Parameters<typeof document>[1];
    const result = await document(ctx, input);
    expect(result).toMatchObject({ verificationInconclusive: true });
    expect(JSON.stringify(result)).not.toContain(sessionSecret);
    const expanded = getResultSummary(result, "document_vulnerability");
    expect(expanded?.fullText).toContain("[REDACTED]");
    expect(expanded?.fullText).not.toContain(sessionSecret);
    expect(result.pocPath).not.toContain("synthetic-secret-value");
    const candidatePath = join(
      rootPath,
      "candidates",
      `${result.candidateId}.json`,
    );
    expect(readFileSync(candidatePath, "utf8")).not.toContain(
      "synthetic-secret-value",
    );
    expect(readFileSync(candidatePath, "utf8")).not.toContain(sessionSecret);
    expect(readCandidateFile(rootPath, result.candidateId ?? "")).toMatchObject(
      {
        target: "https://example.com/?token=[REDACTED]",
        targetIdentity: expect.stringMatching(/^[a-f0-9]{64}$/),
        attempts: [
          {
            reasoning: "Saw [REDACTED] and [REDACTED] in the response.",
          },
        ],
      },
    );
    const retry = await document(
      ctx,
      { candidateId: result.candidateId },
      "retry",
    );
    expect(retry.candidateId).toBe(result.candidateId);
    expect(
      readCandidateFile(rootPath, result.candidateId ?? "").attempts,
    ).toHaveLength(2);
    const script = join(rootPath, result.pocPath ?? "");
    expect(readFileSync(script, "utf8")).not.toContain(
      "synthetic-secret-value",
    );
    const sidecar = readFileSync(`${script}.output.json`, "utf8");
    expect(sidecar).not.toContain("synthetic-secret-value");
    expect(sidecar).not.toContain(sessionSecret);
    expect(JSON.parse(sidecar).description).toBe(
      "Description [REDACTED] and [REDACTED]",
    );

    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const settledInput = { ...input, candidateId: result.candidateId };
    const settled = await document(ctx, settledInput, "confirm");
    expect(settled).toMatchObject({ success: true });
    const candidate = readCandidateFile(rootPath, result.candidateId ?? "");
    expect(candidate.findingId).toContain("finding-redacted-redacted");
    expect(candidate.findingId).not.toContain(sessionSecret);
    expect(settled.filepath).toBe(
      join(rootPath, "findings", `${candidate.findingId}.md`),
    );
    expect(JSON.stringify(settled)).not.toContain(sessionSecret);
    const summaryPath = join(rootPath, "findings-summary.md");
    rmSync(summaryPath);
    await document(ctx, settledInput, "confirm");
    expect(readFileSync(summaryPath, "utf8")).toContain(candidate.title);
  });

  it.each([
    false,
    true,
  ])("keeps only a redacted copy of the executed script (injected: %s)", async (injected) => {
    const secret = "synthetic-secret-value";
    const ctx = { ...makeToolContext(rootPath), secretValues: [secret] };
    if (injected) {
      ctx.backends = LocalBackends(ctx);
      const readRaw = ctx.backends.fs.readRaw;
      vi.spyOn(ctx.backends.fs, "readRaw").mockImplementation(async (path) => {
        const read = await readRaw(path);
        return read.success
          ? { ...read, content: read.content.replaceAll(secret, "[redacted]") }
          : read;
      });
    }
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const result = await document(ctx, {
      pocContent: `value='${secret}'
test "${"$"}value" = 'synthetic-''secret-value' || exit 9
echo "execution succeeded"`,
    });
    expect(result).toMatchObject({ verificationInconclusive: true });
    expect(mockedJudgeFinding.mock.calls[0]?.[0].pocOutput.stdout).toContain(
      "execution succeeded",
    );
    const scriptPath = join(rootPath, result.pocPath ?? "");
    const script = readFileSync(scriptPath, "utf8");
    expect(script).toContain("[REDACTED]");
    expect(script).not.toContain(secret);
    expect(readdirSync(join(rootPath, "pocs")).sort()).toEqual(
      [
        scriptPath.split("/").at(-1),
        `${scriptPath.split("/").at(-1)}.output.json`,
      ].sort(),
    );
  });

  it.each([
    false,
    true,
  ])("checks scratch ownership after cancellation (edited: %s)", async (edited) => {
    const secret = "synthetic-scratch-value";
    const controller = new AbortController();
    const base = {
      ...makeToolContext(rootPath),
      secretValues: [secret],
      abortSignal: controller.signal,
    };
    const ctx = { ...base, backends: LocalBackends(base) };
    let scratch = "";
    mockedJudgeFinding.mockImplementationOnce(async () => {
      const name = readdirSync(ctx.session.pocsPath).find((file) =>
        file.startsWith(".execution-"),
      );
      expect(name).toBeDefined();
      scratch = join(ctx.session.pocsPath, name ?? "");
      expect(readFileSync(scratch, "utf8")).toContain(secret);
      if (edited) writeFileSync(scratch, "A different file's contents.");
      controller.abort();
      return inconclusive("control-absent");
    });
    await document(ctx, { pocContent: `printf '%s' '${secret}'` });
    expect(scratch).not.toBe("");
    if (edited) {
      expect(readFileSync(scratch, "utf8")).toBe(
        "A different file's contents.",
      );
    } else {
      expect(existsSync(scratch)).toBe(false);
    }
  });

  it("preserves typed verdicts when a known secret equals an enum value", async () => {
    const ctx = { ...makeToolContext(rootPath), secretValues: ["confirmed"] };
    mockedJudgeFinding.mockResolvedValueOnce({
      ...makeAcceptedJudgeResult(),
      reasoning: "Saw confirmed in the response.",
    });
    expect(await document(ctx)).toMatchObject({
      success: true,
      decision: "confirmed",
      finding: {
        judge: {
          decision: "confirmed",
          reasoning: "Saw [REDACTED] in the response.",
        },
      },
    });
  });

  it("redacts the Judge observation before saving report JSON", async () => {
    const secret = "synthetic-observation-value";
    const ctx = { ...makeToolContext(rootPath), secretValues: [secret] };
    mockedJudgeFinding.mockResolvedValueOnce({
      ...makeAcceptedJudgeResult(),
      observation: `Observed ${secret}`,
    });
    const result = await document(ctx);
    expect(result.success).toBe(true);
    const json = readFileSync(
      (result.filepath ?? "").replace(/\.md$/, ".json"),
      "utf8",
    );
    expect(json).not.toContain(secret);
    expect(JSON.parse(json).judge.observation).toBe("Observed [REDACTED]");
  });

  it("uses a redacted title in the report filename and the candidate's finding ID", async () => {
    const ctx = {
      ...makeToolContext(rootPath),
      secretValues: ["synthetic-secret-value"],
    };
    const input = { title: "Finding synthetic-secret-value" };
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx, input);
    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());
    const result = await document(ctx, {
      ...input,
      candidateId: first.candidateId,
    });
    expect(result.success).toBe(true);
    expect(result.filepath).toContain("finding-redacted-");
    expect(
      readCandidateFile(rootPath, first.candidateId ?? "").findingId,
    ).toContain("finding-redacted-");
  });

  it("redacts a copied registry title in the duplicate record and response", async () => {
    const ctx = {
      ...makeToolContext(rootPath),
      secretValues: ["synthetic-secret-value"],
    };
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx);
    const matchedFinding = { title: "Existing synthetic-secret-value" };
    ctx.findingsRegistry = {
      isDuplicate: () => ({
        duplicate: true,
        matchType: "exact",
        matchedFinding,
      }),
    } as unknown as typeof ctx.findingsRegistry;

    expect(
      await document(ctx, { candidateId: first.candidateId }),
    ).toMatchObject({
      duplicate: true,
      matchedFinding: "Existing [REDACTED]",
    });
    expect(readCandidateFile(rootPath, first.candidateId ?? "")).toMatchObject({
      duplicateOf: "Existing [REDACTED]",
    });
  });

  it("does not replace candidate history after an unreadable record", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const read = local.fs.readRaw;
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx);
    const id = first.candidateId ?? "";
    const saved = readCandidateFile(rootPath, id);
    vi.spyOn(local.fs, "readRaw").mockImplementation((path) =>
      path.includes("/candidates/")
        ? Promise.resolve({
            success: false,
            error: "read temporarily unavailable",
            path,
            content: "",
          })
        : read(path),
    );
    expect(await document(ctx)).toMatchObject({
      success: false,
      error: "read temporarily unavailable",
    });
    expect(readCandidateFile(rootPath, id)).toEqual(saved);
  });

  it("redacts a known secret split across command chunks before saving output", async () => {
    const base = {
      ...makeToolContext(rootPath),
      secretValues: ["synthetic-secret-value"],
    };
    const local = LocalBackends(base);
    const run = local.command.run.bind(local.command);
    vi.spyOn(local.command, "run").mockImplementation(
      async function* (cmd, options) {
        if (!cmd.startsWith("bash ") || cmd.startsWith("bash -n ")) {
          yield* run(cmd, options);
          return;
        }
        yield { type: "stdout", seq: 0, bytes: "synthetic-" };
        yield { type: "stdout", seq: 1, bytes: "secret-value" };
        yield { type: "stderr", seq: 2, bytes: "synthetic-secret-" };
        yield { type: "stderr", seq: 3, bytes: "value" };
        yield { type: "end", exitCode: 0, timedOut: false };
      },
    );
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const result = await document({ ...base, backends: local });
    expect(result).toMatchObject({ verificationInconclusive: true });
    const path = join(rootPath, result.pocPath ?? "");
    expect(
      JSON.parse(readFileSync(`${path}.output.json`, "utf8")),
    ).toMatchObject({
      stdout: "[REDACTED]",
      stderr: "[REDACTED]",
    });
  });

  it("leaves both candidate records intact when a copied record has the wrong ID", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const original = await document(ctx);
    const copy = await document(ctx, { title: "Another candidate" });
    expect(original.candidateId).toBeTruthy();
    expect(copy.candidateId).toBeTruthy();
    const originalPath = join(
      rootPath,
      "candidates",
      `${original.candidateId}.json`,
    );
    const copyPath = join(rootPath, "candidates", `${copy.candidateId}.json`);
    const bytes = readFileSync(originalPath, "utf8");
    writeFileSync(copyPath, bytes);
    const pocs = readdirSync(ctx.session.pocsPath).sort();

    expect(
      await document(ctx, { candidateId: copy.candidateId }),
    ).toMatchObject({
      success: false,
      error: "Stored candidate ID does not match the requested record",
    });
    expect(readFileSync(originalPath, "utf8")).toBe(bytes);
    expect(readFileSync(copyPath, "utf8")).toBe(bytes);
    expect(readdirSync(ctx.session.pocsPath).sort()).toEqual(pocs);
    expect(mockedJudgeFinding).toHaveBeenCalledTimes(2);
  });

  it.each([
    "none",
    "script",
    "sidecar",
    "corrupt sidecar",
    "missing script",
  ])("replays the same failed-report cleanup operations after the clock changes (%s)", async (edit) => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());

    const journal: {
      descriptor: string;
      outcome: { result: unknown } | { error: unknown };
    }[] = [];
    const replayed: string[] = [];
    let replay = false;
    async function step<T>(descriptor: string, run: () => Promise<T>) {
      if (replay) {
        const recorded = journal[replayed.length];
        replayed.push(descriptor);
        expect(descriptor).toBe(recorded?.descriptor);
        if (!recorded) throw new Error(`Missing recorded step: ${descriptor}`);
        if ("error" in recorded.outcome) throw recorded.outcome.error;
        return recorded.outcome.result as T;
      }
      try {
        const result = await run();
        journal.push({ descriptor, outcome: { result } });
        return result;
      } catch (error) {
        journal.push({ descriptor, outcome: { error } });
        throw error;
      }
    }

    let script = "";
    let sidecar = "";
    let editedContent: string | undefined;
    const ctx = {
      ...base,
      backends: {
        ...local,
        command: {
          ...local.command,
          async *run(...args: Parameters<typeof local.command.run>) {
            yield* await step(`command:${args[0]}`, async () => {
              const events: CommandEvent[] = [];
              for await (const event of local.command.run(...args))
                events.push(event);
              return events;
            });
          },
        },
        fs: {
          ...local.fs,
          write: (...args: Parameters<typeof local.fs.write>) =>
            step(`write:${args[0]}`, async () => {
              const [path] = args;
              if (path.endsWith(".sh")) script = path;
              if (path.endsWith(".output.json")) sidecar = path;
              if (path === join(rootPath, "findings-summary.md")) {
                if (edit === "script") {
                  editedContent = `${readFileSync(script, "utf8")}\n# external edit\n`;
                  writeFileSync(script, editedContent);
                } else if (edit === "sidecar" || edit === "corrupt sidecar") {
                  editedContent =
                    edit === "sidecar"
                      ? JSON.stringify({
                          ...JSON.parse(readFileSync(sidecar, "utf8")),
                          stdout: "external edit",
                        })
                      : "{ corrupted JSON";
                  writeFileSync(sidecar, editedContent);
                } else if (edit === "missing script") {
                  rmSync(script);
                }
                throw new Error("report unavailable");
              }
              return local.fs.write(...args);
            }),
          readRaw: (path: string) =>
            step(`readRaw:${path}`, () => local.fs.readRaw(path)),
          delete: (...args: Parameters<typeof local.fs.delete>) =>
            step(`delete:${args[0]}`, () => local.fs.delete(...args)),
        },
      },
    };
    const now = vi.spyOn(Date.prototype, "toISOString");
    try {
      now.mockReturnValue("2026-12-31T10:09:00.000Z");
      const first = await document(ctx);
      expect(first).toMatchObject({
        success: false,
        error: "report unavailable",
      });
      const recorded = journal.map(({ descriptor }) => descriptor);
      const preserveScript = edit === "script";
      const preserveSidecar = edit === "sidecar" || edit === "corrupt sidecar";
      const reportJson = recorded
        .find(
          (entry) =>
            entry.startsWith(`write:${base.session.findingsPath}`) &&
            entry.endsWith(".json"),
        )
        ?.slice("write:".length);
      const reportMd = reportJson?.replace(/\.json$/, ".md");
      expect(reportJson).toBeDefined();
      expect(
        recorded.slice(
          recorded.indexOf(`write:${join(rootPath, "findings-summary.md")}`) +
            1,
        ),
      ).toEqual([
        `readRaw:${script}`,
        ...(preserveScript || edit === "missing script"
          ? []
          : [`delete:${script}`]),
        `readRaw:${sidecar}`,
        ...(preserveSidecar ? [] : [`delete:${sidecar}`]),
        `readRaw:${reportJson}`,
        `delete:${reportJson}`,
        `readRaw:${reportMd}`,
        `delete:${reportMd}`,
      ]);
      expect(existsSync(script)).toBe(preserveScript);
      expect(existsSync(sidecar)).toBe(preserveSidecar);
      if (preserveScript || preserveSidecar)
        expect(readFileSync(preserveScript ? script : sidecar, "utf8")).toBe(
          editedContent,
        );
      expect(readdirSync(base.session.findingsPath)).toEqual([]);

      now.mockReturnValue("2026-12-31T10:19:00.000Z");
      replay = true;
      expect(await document(ctx)).toEqual(first);
      expect(replayed).toEqual(recorded);
    } finally {
      now.mockRestore();
    }
  });

  it("removes large foreground evidence after a report write fails", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base, undefined, {
      maxTextFileBytes: Infinity,
    });
    const originalWrite = local.fs.write;
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    let largePath: string | undefined;
    vi.spyOn(local.fs, "write").mockImplementation((path, content, options) => {
      if (path.endsWith("-evidence.txt")) largePath = path;
      if (path.startsWith(base.session.findingsPath) && path.endsWith(".json"))
        return Promise.resolve({
          success: false,
          error: "report unavailable",
          path,
        });
      return originalWrite(path, content, options);
    });
    expect(
      await document(ctx, { evidence: "A".repeat(1024 * 1024 + 1) }),
    ).toMatchObject({
      success: false,
      error: "report unavailable",
    });
    expect(largePath).toBeDefined();
    expect(existsSync(largePath ?? "")).toBe(false);
  });

  it("keeps a user edit to a superseded candidate PoC", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx);
    const oldPoc = join(rootPath, first.pocPath ?? "");
    writeFileSync(oldPoc, "edited by the user");
    const retry = await document(ctx, { candidateId: first.candidateId });
    expect(retry).toMatchObject({ verificationInconclusive: true });
    expect(retry.pocPath).not.toBe(first.pocPath);
    expect(readFileSync(oldPoc, "utf8")).toBe("edited by the user");
    expect(existsSync(`${oldPoc}.output.json`)).toBe(true);
  });

  it("publishes once at the same path when a durable call replays over its own files", async () => {
    const base = makeToolContext(rootPath);
    const ctx = { ...base, backends: LocalBackends(base) };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());

    const first = await document(ctx, {}, "replayed-call");
    expect(first).toMatchObject({ success: true });
    await new Promise((resolve) => setTimeout(resolve, 5));
    const replay = await document(ctx, {}, "replayed-call");

    expect(replay).toMatchObject({ success: true, filepath: first.filepath });
    expect(findingFiles(rootPath)).toHaveLength(1);
    const summary = readFileSync(join(rootPath, "findings-summary.md"), "utf8");
    const reportName = posix.basename(first.filepath ?? "");
    expect(summary.split(reportName).length - 1).toBe(1);
  });

  it("keeps another claim's PoC when a durable submission reusing it is rejected", async () => {
    const base = makeToolContext(rootPath);
    const ctx = { ...base, backends: LocalBackends(base) };
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx, {}, "first-claim");
    expect(first).toMatchObject({ verificationInconclusive: true });
    const firstPoc = join(rootPath, first.pocPath ?? "");

    mockedJudgeFinding.mockResolvedValueOnce(contradicted);
    const second = await document(
      ctx,
      { title: "A different claim", endpoint: "/other" },
      "second-claim",
    );

    expect(second).toMatchObject({ judgeRejected: true });
    expect(existsSync(firstPoc)).toBe(true);
  });

  it("keeps the committed report and a user edit when a durable call replays", async () => {
    const base = makeToolContext(rootPath);
    const ctx = { ...base, backends: LocalBackends(base) };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const first = await document(ctx, {}, "replayed-call");
    const md = first.filepath ?? "";
    const edited = `${readFileSync(md, "utf8")}\nReviewer note.\n`;
    writeFileSync(md, edited);

    const replay = await document(ctx, {}, "replayed-call");

    expect(replay).toMatchObject({ success: true, filepath: md });
    expect(readFileSync(md, "utf8")).toBe(edited);
  });

  it("returns the saved finding when a durable replay scores it differently", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const first = await document(ctx, {}, "replayed-call");
    const jsonPath = (first.filepath ?? "").replace(/\.md$/, ".json");
    const saved = JSON.parse(readFileSync(jsonPath, "utf8"));
    writeFileSync(jsonPath, JSON.stringify({ ...saved, severity: "LOW" }));
    rmSync(first.filepath ?? "");
    const readRaw = local.fs.readRaw.bind(local.fs);
    let reportReads = 0;
    vi.spyOn(local.fs, "readRaw").mockImplementation(async (path) =>
      path === jsonPath && ++reportReads > 1
        ? { success: false, path, content: "", error: "transient read failure" }
        : readRaw(path),
    );

    const replay = await document(ctx, {}, "replayed-call");

    expect(reportReads).toBe(1);
    expect(replay.finding).toMatchObject({ severity: "LOW" });
    expect(replay.message).toContain("Finding documented: [LOW]");
    expect(readFileSync(first.filepath ?? "", "utf8")).toContain(
      "**Severity:** LOW",
    );
    const summary = readFileSync(join(rootPath, "findings-summary.md"), "utf8");
    expect(summary.split(posix.basename(first.filepath ?? "")).length - 1).toBe(
      1,
    );
  });

  it.each([
    true,
    false,
  ])("adds the summary entry on replay when the first run stopped before it (notFound: %s)", async (reportsNotFound) => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const ctx = { ...base, backends: local };
    if (!reportsNotFound) {
      const readRaw = local.fs.readRaw.bind(local.fs);
      vi.spyOn(local.fs, "readRaw").mockImplementation(async (path) => {
        const read = await readRaw(path);
        return read.notFound
          ? { success: false, error: "HTTP 404", content: "", path }
          : read;
      });
    }
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const write = local.fs.write.bind(local.fs);
    const summaryFail = vi
      .spyOn(local.fs, "write")
      .mockImplementation((path, content, options) =>
        path.endsWith("findings-summary.md")
          ? Promise.resolve({ success: false, error: "stopped", path })
          : write(path, content, options),
      );
    const first = await document(ctx, {}, "replayed-call");
    summaryFail.mockRestore();

    await document(ctx, {}, "replayed-call");

    const summary = readFileSync(join(rootPath, "findings-summary.md"), "utf8");
    expect(summary.split(posix.basename(first.filepath ?? "")).length - 1).toBe(
      1,
    );
  });

  it("reconciles the summary for a candidate already linked to a report", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const candidate = await document(ctx, {}, "first-attempt");
    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());
    const write = local.fs.write.bind(local.fs);
    const unavailable = vi
      .spyOn(local.fs, "write")
      .mockImplementation((path, content, options) =>
        path.endsWith("findings-summary.md")
          ? Promise.resolve({
              success: false,
              error: "summary unavailable",
              path,
            })
          : write(path, content, options),
      );
    const input = { candidateId: candidate.candidateId };
    const first = await document(ctx, input, "confirm-candidate");
    expect(first.success).toBe(true);
    const summaryPath = join(rootPath, "findings-summary.md");
    expect(existsSync(summaryPath)).toBe(false);
    unavailable.mockRestore();

    const unrelatedSummary = "# Findings Summary\n\n- Unrelated finding\n";
    writeFileSync(summaryPath, unrelatedSummary);
    const readRaw = local.fs.readRaw.bind(local.fs);
    const summaryReadFailure = vi
      .spyOn(local.fs, "readRaw")
      .mockImplementation((path) =>
        path === summaryPath
          ? Promise.resolve({
              success: false,
              error: "transient summary read failure",
              content: "",
              path,
            })
          : readRaw(path),
      );

    const calls = mockedJudgeFinding.mock.calls.length;
    expect(await document(ctx, input, "confirm-candidate")).toMatchObject({
      duplicate: true,
      candidateId: candidate.candidateId,
    });
    expect(mockedJudgeFinding).toHaveBeenCalledTimes(calls);
    expect(readFileSync(summaryPath, "utf8")).toBe(unrelatedSummary);
    summaryReadFailure.mockRestore();

    await document(ctx, input, "confirm-candidate");
    await document(ctx, input, "confirm-candidate");
    expect(mockedJudgeFinding).toHaveBeenCalledTimes(calls);
    const summary = readFileSync(summaryPath, "utf8");
    expect(summary.startsWith(unrelatedSummary)).toBe(true);
    expect(summary.split(posix.basename(first.filepath ?? "")).length - 1).toBe(
      1,
    );
  });

  it("writes a recovered summary entry from the saved report", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const write = local.fs.write.bind(local.fs);
    const summaryFail = vi
      .spyOn(local.fs, "write")
      .mockImplementation((path, content, options) =>
        path.endsWith("findings-summary.md")
          ? Promise.resolve({ success: false, error: "stopped", path })
          : write(path, content, options),
      );
    const first = await document(ctx, {}, "replayed-call");
    summaryFail.mockRestore();
    const jsonPath = (first.filepath ?? "").replace(/\.md$/, ".json");
    const saved = JSON.parse(readFileSync(jsonPath, "utf8"));
    writeFileSync(jsonPath, JSON.stringify({ ...saved, severity: "LOW" }));

    await document(ctx, {}, "replayed-call");

    const summary = readFileSync(join(rootPath, "findings-summary.md"), "utf8");
    expect(summary).toContain("- [LOW]");
  });

  it("keeps a committed report when a durable replay fails partway", async () => {
    const base = makeToolContext(rootPath);
    const local = LocalBackends(base);
    const ctx = { ...base, backends: local };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());
    const first = await document(ctx, {}, "replayed-call");
    const before = readdirSync(join(rootPath, "findings")).sort();
    const write = local.fs.write.bind(local.fs);
    vi.spyOn(local.fs, "write").mockImplementation((path, content, options) =>
      path.endsWith("findings-summary.md")
        ? Promise.reject(new Error("summary unavailable"))
        : write(path, content, options),
    );

    await document(ctx, {}, "replayed-call");

    expect(existsSync(first.filepath ?? "")).toBe(true);
    expect(readdirSync(join(rootPath, "findings")).sort()).toEqual(before);
  });

  it("never overwrites another finding's file at a replayed call's report path", async () => {
    const base = makeToolContext(rootPath);
    const ctx = { ...base, backends: LocalBackends(base) };
    mockedJudgeFinding.mockResolvedValue(makeAcceptedJudgeResult());

    const first = await document(ctx, {}, "replayed-call");
    expect(first).toMatchObject({ success: true });
    const jsonPath = join(
      rootPath,
      "findings",
      findingFiles(rootPath)[0] ?? "",
    );
    const foreign = JSON.stringify({
      sessionId: "other",
      title: "Other finding",
    });
    writeFileSync(jsonPath, foreign);

    const replay = await document(ctx, {}, "replayed-call");

    expect(replay).toMatchObject({ success: false });
    expect(readFileSync(jsonPath, "utf8")).toBe(foreign);
  });

  it("saves a first sandbox candidate and keeps edits even when delete ignores expected", async () => {
    const base = makeToolContext(rootPath);
    base.session.config = { remoteFileWorkspaceRoot: rootPath };
    const local = LocalBackends(base);
    const remove = vi.fn((path: string) => local.fs.delete(path));
    const ctx = {
      ...base,
      backends: {
        ...local,
        sandboxed: true,
        fs: {
          ...local.fs,
          async readRaw(path: string) {
            const result = await local.fs.readRaw(path);
            return result.notFound
              ? { success: false, error: "HTTP 404", content: "", path }
              : result;
          },
          delete: remove,
        },
      },
    };
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));

    const first = await document(ctx);
    expect(first).toMatchObject({ verificationInconclusive: true });
    const root = join(rootPath, ".pensar");
    const saved = readCandidateFile(root, first.candidateId ?? "");
    const oldPoc = join(root, first.pocPath ?? "");
    writeFileSync(oldPoc, "edited retained file");
    const retry = await document(
      ctx,
      { candidateId: first.candidateId },
      "retry",
    );
    expect(retry).toMatchObject({ verificationInconclusive: true });
    expect(
      readCandidateFile(root, first.candidateId ?? "").attempts,
    ).toHaveLength(saved.attempts.length + 1);
    expect(readFileSync(oldPoc, "utf8")).toBe("edited retained file");
    expect(remove.mock.calls.some(([path]) => path === oldPoc)).toBe(false);
    expect(existsSync(`${oldPoc}.output.json`)).toBe(true);

    const accept = makeAcceptedJudgeResult();
    mockedJudgeFinding.mockResolvedValue(accept);
    const write = local.fs.write;
    let editedReport: string | undefined;
    vi.spyOn(ctx.backends.fs, "write").mockImplementation(
      async (path, content, options) => {
        if (path.endsWith(".md") && path.includes("/findings/")) {
          if (editedReport)
            writeFileSync(editedReport, "edited uncommitted file");
          return { success: false, error: "report unavailable", path };
        }
        const result = await write(path, content, options);
        if (
          result.success &&
          path.endsWith(".json") &&
          path.includes("/findings/")
        )
          editedReport = path;
        return result;
      },
    );
    expect(
      await document(ctx, { candidateId: first.candidateId }, "failed-report"),
    ).toMatchObject({
      success: false,
      error: "report unavailable",
    });
    expect(readFileSync(editedReport ?? "", "utf8")).toBe(
      "edited uncommitted file",
    );
    expect(remove.mock.calls.some(([path]) => path === editedReport)).toBe(
      false,
    );
  });

  it("records candidate history once per durable submission", async () => {
    const base = makeToolContext(rootPath);
    const ctx = { ...base, backends: LocalBackends(base) };
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx, {}, "first-submission");
    const id = first.candidateId ?? "";
    expect(first.verificationInconclusive).toBe(true);
    const original = readCandidateFile(rootPath, id).attempts;
    expect(original).toHaveLength(1);
    expect(await document(ctx, {}, "first-submission")).toMatchObject({
      verificationInconclusive: true,
      candidateId: id,
    });
    expect(readCandidateFile(rootPath, id).attempts).toEqual(original);
    expect(await document(ctx, {}, "second-submission")).toMatchObject({
      verificationInconclusive: true,
      candidateId: id,
    });
    const attempts = readCandidateFile(rootPath, id).attempts;
    expect(attempts).toHaveLength(2);
    expect(attempts[0]?.writeId).toEqual(expect.any(String));
    expect(attempts[1]?.writeId).not.toBe(attempts[0]?.writeId);
  });

  it("appends verification history when a repeat submission derives the same candidate ID", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding
      .mockResolvedValueOnce(inconclusive("control-absent"))
      .mockResolvedValueOnce(inconclusive("authentication-lost"));

    const first = await document(ctx);
    const second = await document(ctx);

    expect(second.candidateId).toBe(first.candidateId);
    expect(
      readCandidateFile(rootPath, first.candidateId ?? "").attempts,
    ).toMatchObject([
      { decision: "inconclusive", unavailableReason: "control-absent" },
      { decision: "inconclusive", unavailableReason: "authentication-lost" },
    ]);
  });

  it("starts a new candidate instead of changing one owned by another target", async () => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValue(inconclusive("control-absent"));
    const first = await document(ctx, { targetId: "target-a" });
    const firstId = first.candidateId ?? "";
    const saved = readCandidateFile(rootPath, firstId);
    const savedPocPath = join(rootPath, saved.pocPath ?? "");
    const savedPoc = readFileSync(savedPocPath, "utf8");

    const retry = await document(ctx, {
      targetId: "target-b",
      candidateId: firstId,
    });
    const retryId = retry.candidateId ?? "";

    expect(retryId).not.toBe(firstId);
    expect(readCandidateFile(rootPath, retryId)).toMatchObject({
      target: "target-b",
      status: "inconclusive",
      attempts: [
        { decision: "inconclusive", unavailableReason: "control-absent" },
      ],
    });
    expect(readCandidateFile(rootPath, firstId)).toEqual(saved);
    expect(readFileSync(savedPocPath, "utf8")).toBe(savedPoc);
  });

  it.each([
    "early",
    "late",
  ] as const)("settles a saved candidate on a %s registry duplicate", async (when) => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx);
    const candidateId = first.candidateId ?? "";
    const saved = readCandidateFile(rootPath, candidateId);
    const match = {
      duplicate: true,
      matchType: "exact",
      matchedFinding: { title: "Existing finding", targetId: ctx.target },
    };
    const register = vi.fn(async () => match);
    ctx.findingsRegistry = {
      isDuplicate: () => (when === "early" ? match : { duplicate: false }),
      register,
    } as unknown as typeof ctx.findingsRegistry;
    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());

    const retry = await document(ctx, { candidateId });

    const duplicateResult = {
      success: false,
      duplicate: true,
      candidateId,
      decision: "confirmed",
      matchedFinding: "Existing finding",
    };
    expect(retry).toMatchObject(duplicateResult);
    expect(readCandidateFile(rootPath, candidateId)).toEqual({
      ...saved,
      status: "confirmed",
      duplicateOf: "Existing finding",
    });
    expect(await document(ctx, { candidateId })).toMatchObject(duplicateResult);
    expect(register).toHaveBeenCalledTimes(when === "early" ? 0 : 1);
    expect(mockedJudgeFinding).toHaveBeenCalledTimes(when === "early" ? 1 : 2);
    expect(findingFiles(rootPath)).toEqual([]);
  });

  it("settles a single-target candidate against a finding registered without a target ID", async () => {
    const ctx = makeToolContext(rootPath);
    const registry = new FindingsRegistry();
    ctx.findingsRegistry = registry;
    mockedJudgeFinding
      .mockResolvedValueOnce(inconclusive("control-absent"))
      .mockResolvedValueOnce(makeAcceptedJudgeResult());

    const claim = { title: "Missing Auth for Admin Data" };
    const first = await document(ctx, claim);
    expect(first).toMatchObject({ verificationInconclusive: true });
    const title = "Missing Auth for Admin Endpoint";
    expect(await document(ctx, { title })).toMatchObject({ success: true });
    expect(registry.getFindings()).toHaveLength(1);
    expect(registry.getFindings()[0]?.targetId).toBeUndefined();

    const candidateId = first.candidateId ?? "";
    expect(await document(ctx, { ...claim, candidateId })).toMatchObject({
      duplicate: true,
      decision: "confirmed",
      candidateId,
      matchedFinding: title,
    });
    expect(readCandidateFile(rootPath, candidateId)).toMatchObject({
      status: "confirmed",
      duplicateOf: title,
    });
    expect(mockedJudgeFinding).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["early", "target-b"],
    ["late", "target-b"],
    ["early", undefined],
  ] as const)("leaves a candidate unchanged on a %s duplicate owned by %s", async (when, targetId) => {
    const ctx = makeToolContext(rootPath);
    mockedJudgeFinding.mockResolvedValueOnce(inconclusive("control-absent"));
    const first = await document(ctx, { targetId: "target-a" });
    const candidateId = first.candidateId ?? "";
    const saved = readCandidateFile(rootPath, candidateId);
    const proofFiles = readdirSync(ctx.session.pocsPath).sort();
    const match = {
      duplicate: true,
      matchType: "exact",
      matchedFinding: { title: "Existing finding", targetId },
    };
    ctx.findingsRegistry = {
      isDuplicate: () => (when === "early" ? match : { duplicate: false }),
      register: async () => match,
    } as unknown as typeof ctx.findingsRegistry;
    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());

    const retry = await document(ctx, { candidateId, targetId: "target-a" });

    expect(retry).toMatchObject({ success: false, duplicate: true });
    expect(retry.decision).toBeUndefined();
    expect(readCandidateFile(rootPath, candidateId)).toEqual(saved);
    expect(readdirSync(ctx.session.pocsPath).sort()).toEqual(proofFiles);
  });

  it("keeps a confirmed finding when verifying the same claim on another target fails", async () => {
    const ctx = makeToolContext(rootPath);
    ctx.session.targets.push("https://example.org");
    mockedJudgeFinding.mockResolvedValueOnce(makeAcceptedJudgeResult());
    const confirmed = await document(ctx, { targetId: "https://example.com" });
    expect(confirmed.success).toBe(true);
    const [findingFile] = findingFiles(rootPath);
    const before = readFileSync(
      join(rootPath, "findings", findingFile),
      "utf8",
    );

    mockedJudgeFinding.mockRejectedValueOnce(new Error("judge timed out"));
    const failed = await document(ctx, {
      targetId: "https://example.org",
      endpoint: "https://example.org/admin",
    });

    expect(failed).toMatchObject({
      verificationInconclusive: true,
      unavailableReason: "judge-timeout",
    });
    expect(findingFiles(rootPath)).toEqual([findingFile]);
    expect(readFileSync(join(rootPath, "findings", findingFile), "utf8")).toBe(
      before,
    );
  });
});
