import { describe, expect, it, vi } from "vitest";

const constructorCalls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("../../harness/offensiveSecurityAgent", () => ({
  OffensiveSecurityAgent: class {
    constructor(input: Record<string, unknown>) {
      constructorCalls.push(input);
    }
  },
}));

import { CredentialManager } from "../../credentials";
import type { SpecializedAgentInput } from "../../harness";
import { createAgentFromConfig } from "../../harness/agentRunner";
import { nativeAgentDefinition } from "../../harness/agentSpawn";
import {
  type FindingJudgeConfigInput,
  findingJudgeConfig,
  validateGroundedAnswer,
} from "./config";

type FindingJudgeAgentInput = SpecializedAgentInput & FindingJudgeConfigInput;

function built(opts: FindingJudgeAgentInput) {
  const definition = nativeAgentDefinition(findingJudgeConfig, opts, "");
  return { definition, state: definition.createState?.(opts) as never };
}

function makeOpts(
  overrides: Partial<FindingJudgeAgentInput> = {},
): FindingJudgeAgentInput {
  return {
    model: "test-model",
    session: {
      rootPath: "/tmp/session",
      targets: ["https://example.com"],
      // biome-ignore lint/suspicious/noExplicitAny: minimal SessionInfo stand-in
    } as any,
    finding: {
      pocScript: 'echo "evidence"',
      pocType: "bash",
      pocOutput: { stdout: "evidence", stderr: "", exitCode: 0 },
      claim: {
        title: "Exposed data",
        description: "desc",
        impact: "impact",
        evidence: "evidence",
        endpoint: "https://example.com/api",
      },
    },
    ...overrides,
  };
}

describe("finding judge config — golden prompt/toolset", () => {
  it("includes verification, browser, and email/SMS read tools and excludes forbidden tools", () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    const active = definition.activeTools(opts, state);
    expect(active).toEqual([
      "execute_command",
      "command_job",
      "http_request",
      "browser_navigate",
      "browser_snapshot",
      "browser_screenshot",
      "browser_click",
      "browser_fill",
      "browser_evaluate",
      "browser_get_cookies",
      "computer_use",
      "read_file",
      "list_files",
      "grep",
      "web_search",
      "get_page",
      "email_list_inboxes",
      "email_list_messages",
      "email_search_messages",
      "email_get_message",
      "sms_list_messages",
      "response",
    ]);

    const forbidden = [
      "document_vulnerability",
      "spawn_agent",
      "spawn_pentest_agent",
      "spawn_coding_agent",
      "create_task",
      "update_task",
      "list_tasks",
      "report_error",
      "send_email",
    ];
    for (const tool of forbidden) {
      expect(findingJudgeConfig.tools).not.toContain(tool);
      expect(active).not.toContain(tool);
    }
    expect(findingJudgeConfig.tools).not.toContain("response");
  });

  it("includes credential ids without values in the judge task prompt", () => {
    const credentialManager = new CredentialManager();
    credentialManager.addFromAuthCredentials({
      id: "cred-admin-1",
      username: "admin@example.com",
      password: "super-secret-password-value",
      loginUrl: "https://example.com/login",
      context: "Sign in at /login with email and password",
    });
    const opts = makeOpts({ credentialManager });
    const { definition, state } = built(opts);
    const task = definition.prompt(opts, state);
    expect(task).toContain("## Available Credentials");
    expect(task).toContain("cred-admin-1");
    expect(task).not.toContain("super-secret-password-value");
    expect(task).not.toContain("report_error");
  });

  it("notes when BROWSER_COOKIE is present vs absent without leaking its value", () => {
    const withCookie = makeOpts({
      finding: {
        ...makeOpts().finding,
        pocEnvironment: ["BROWSER_COOKIE"],
      },
      environmentVariables: { BROWSER_COOKIE: "sid=very-secret-cookie" },
    });
    const presentBuilt = built(withCookie);
    const presentTask = presentBuilt.definition.prompt(
      withCookie,
      presentBuilt.state,
    );
    expect(presentTask).toContain(
      "The POC ran with these environment variables set: BROWSER_COOKIE.",
    );
    expect(presentTask).not.toContain("very-secret-cookie");

    const withoutCookie = makeOpts({
      finding: {
        ...makeOpts().finding,
        pocEnvironment: ["BROWSER_COOKIE"],
      },
      environmentVariables: {},
    });
    const absentBuilt = built(withoutCookie);
    const absentTask = absentBuilt.definition.prompt(
      withoutCookie,
      absentBuilt.state,
    );
    expect(absentTask).toContain("BROWSER_COOKIE, which is NOT set");
    expect(absentTask).toContain("authentication-lost");
  });

  it("adds no report_error tool and stops only at 60 steps", () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    expect(definition.extraTools?.(opts, state)).toBeUndefined();
    const stops = [definition.stopWhen?.(opts, state)].flat();
    expect(stops).toHaveLength(1);
    const steps = (count: number) =>
      Array.from({ length: count }, () => ({ toolCalls: [] })) as never;
    expect(stops[0]?.({ steps: steps(59) })).toBe(false);
    expect(stops[0]?.({ steps: steps(60) })).toBe(true);
  });

  it("defaults the subagent id/name, unchanged for the same input", () => {
    const opts = makeOpts();
    const { definition, state } = built(opts);
    expect(definition.subagentId?.(opts, state)).toBe("finding-judge");
    expect(definition.subagentName?.(opts, state)).toBe("Finding Judge");
  });

  it("keeps the caller's subagent id/name", () => {
    const opts = makeOpts({ subagentId: "judge-7", subagentName: "Judge 7" });
    const { definition, state } = built(opts);
    expect(definition.subagentId?.(opts, state)).toBe("judge-7");
    expect(definition.subagentName?.(opts, state)).toBe("Judge 7");
  });

  it("resolves target from the finding when set", () => {
    const opts = makeOpts();
    opts.finding.target = "https://example.com/reported-endpoint";
    const { definition, state } = built(opts);
    expect(definition.target?.(opts, state)).toBe(
      "https://example.com/reported-endpoint",
    );
  });

  it("falls back to the session's first target when the finding has none", () => {
    const opts = makeOpts();
    expect(opts.finding.target).toBeUndefined();
    const { definition, state } = built(opts);
    expect(definition.target?.(opts, state)).toBe("https://example.com");
  });
});

describe("finding-judge hook forwarding", () => {
  it("forwards extraTools, subagentSpawner, smsInbox and emailAdapterFor — the hooks the pre-A7 constructor dropped", () => {
    constructorCalls.length = 0;

    const extraTools = { extra_tool: {} };
    const subagentSpawner = { spawnMany: vi.fn() };
    const smsInbox = { reserve: vi.fn(), list: vi.fn() };
    const emailAdapterFor = vi.fn(() => null);

    const input = makeOpts({
      // biome-ignore lint/suspicious/noExplicitAny: fake ToolSet stand-in
      extraTools: extraTools as any,
      // biome-ignore lint/suspicious/noExplicitAny: fake SubagentSpawner stand-in
      subagentSpawner: subagentSpawner as any,
      smsInbox,
      emailAdapterFor,
    });
    createAgentFromConfig(findingJudgeConfig, input, input);

    expect(constructorCalls).toHaveLength(1);
    const forwarded = constructorCalls[0]!;
    expect(forwarded.extraTools).toEqual(extraTools);
    expect(forwarded.subagentSpawner).toBe(subagentSpawner);
    expect(forwarded.smsInbox).toBe(smsInbox);
    expect(forwarded.emailAdapterFor).toBe(emailAdapterFor);
  });
});

describe("validateGroundedAnswer", () => {
  const records = [
    {
      toolCallId: "fetch",
      toolName: "http_request",
      input: { url: "https://example.com/admin" },
      output: {
        status: 200,
        body: "<p>Paid revenue: $4,488.01</p>\n<li>Orders (17)</li>",
      },
    },
  ];
  const answer = {
    decision: "confirmed",
    unavailableReason: "none",
    evidenceIds: ["fetch"],
  } as never as Parameters<typeof validateGroundedAnswer>[0];

  it("asks the judge to re-quote a composed observation instead of accepting it", () => {
    expect(
      validateGroundedAnswer(
        {
          ...answer,
          observation:
            "Other tenant shows: Paid revenue $4,488.01 and 17 orders",
        },
        records,
        [],
      ),
    ).toMatch(/verbatim/);
  });

  it("accepts an exact excerpt from a cited call", () => {
    expect(
      validateGroundedAnswer(
        { ...answer, observation: "<p>Paid revenue: $4,488.01</p>" },
        records,
        [],
      ),
    ).toBeUndefined();
  });

  it("leaves an inconclusive answer alone", () => {
    expect(
      validateGroundedAnswer(
        {
          decision: "inconclusive",
          unavailableReason: "tool-failure",
        } as never,
        records,
        [],
      ),
    ).toBeUndefined();
  });
});

describe("finding judge re-quote", () => {
  const validate = findingJudgeConfig.hooks!.validateResponse!;
  const input = makeOpts();
  const answer = {
    decision: "confirmed",
    unavailableReason: "none",
    observation: "a summary the judge wrote itself",
    evidenceIds: ["fetch"],
  } as never;
  const run = (stepsTaken: number) =>
    ({
      toolRecords: [
        {
          toolCallId: "fetch",
          toolName: "http_request",
          input: {},
          output: { status: 200, body: "other text" },
        },
      ],
      groundingRejections: 0,
      stepsTaken,
    }) as never;

  it("asks once for a re-quote while a step remains", () => {
    const judgeRun = run(3);
    expect(validate(input, answer, judgeRun)).toMatch(/verbatim/);
    expect(validate(input, answer, judgeRun)).toBeUndefined();
  });

  it("accepts the answer on the last step, leaving grounding to downgrade it", () => {
    expect(validate(input, answer, run(59))).toBeUndefined();
  });
});
