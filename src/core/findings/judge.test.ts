import { beforeEach, describe, expect, it, vi } from "vitest";
import type { FindingJudgeInput } from "../agents/finding-judge/types";
import { inheritRuntime } from "../harness/inheritRuntime";
import type { FindingJudgeResult } from "./judge";

const mocks = vi.hoisted(() => ({
  consume: vi.fn(),
  constructorArgs: vi.fn(),
}));

vi.mock("../harness/agentRunner", () => ({
  createAgentFromConfig: (
    _config: unknown,
    _input: unknown,
    options: unknown,
  ) => {
    mocks.constructorArgs(options);
    return { consume: mocks.consume };
  },
}));

const { createJudgeFailureResult, judgeFinding, normalizeJudgeResult } =
  await import("./judge");

it("normalizes an older host verdict with no explicit decision or reason", () => {
  const result = normalizeJudgeResult({
    valid: false,
    findingType: "expected-behavior",
    confidence: 0.9,
    reasoning: "The behavior is expected.",
    concerns: [],
    unavailableReason: "none",
  } satisfies FindingJudgeResult);

  expect(result.decision).toBe("contradicted");
  expect(result.valid).toBe(false);
  expect(result).not.toHaveProperty("unavailableReason");
});

function makeInput(): FindingJudgeInput {
  return {
    pocScript: 'echo "real evidence"',
    pocType: "bash",
    pocPath: "pocs/poc_real.sh",
    target: "https://example.com",
    pocOutput: {
      stdout: "real evidence",
      stderr: "",
      exitCode: 0,
    },
    claim: {
      title: "Exposed Data",
      description: "Sensitive data is exposed.",
      impact: "Attackers can read sensitive data.",
      evidence: "real evidence",
      endpoint: "https://example.com/api/data",
      vulnerabilityClass: "information-disclosure",
    },
  };
}

function makeContext() {
  return {
    model: "test-model",
    session: {
      id: "session-1",
      rootPath: "/tmp/session",
      pocsPath: "/tmp/session/pocs",
      findingsPath: "/tmp/session/findings",
      logsPath: "/tmp/session/logs",
      targets: ["https://example.com"],
      config: {},
    },
    target: "https://example.com",
  } as Parameters<typeof judgeFinding>[1];
}

describe("judgeFinding", () => {
  beforeEach(() => {
    mocks.consume.mockReset();
    mocks.constructorArgs.mockReset();
  });

  it("returns the completed agent judgment with verification metadata", async () => {
    mocks.consume.mockResolvedValue({
      valid: true,
      findingType: "vulnerability",
      confidence: 0.92,
      reasoning: "The rerun reproduced the leaked data from the target.",
      concerns: [],
      verificationSteps: ["Reran the POC."],
      toolEvidence: ["stdout included leaked data."],
      impactAssessment: {
        status: "demonstrated",
        effect: "The target exposed private data.",
        prerequisites: ["Known resource ID"],
      },
      reproducedPoc: true,
      webResearchUsed: false,
      limitations: [],
    });

    const result = await judgeFinding(makeInput(), makeContext());

    expect(result.valid).toBe(true);
    expect(result.confidence).toBe(0.92);
    expect(result.verificationSteps).toEqual(["Reran the POC."]);
    expect(result.impactAssessment).toMatchObject({
      status: "demonstrated",
      prerequisites: ["Known resource ID"],
    });
    expect(mocks.constructorArgs).toHaveBeenCalledWith(
      expect.objectContaining({
        model: "test-model",
        target: "https://example.com",
      }),
    );
  });

  it("forwards the caller-provided subagentId to the judge agent", async () => {
    mocks.consume.mockResolvedValue({
      valid: true,
      findingType: "vulnerability",
      confidence: 0.9,
      reasoning: "ok",
      concerns: [],
      verificationSteps: [],
      toolEvidence: [],
      reproducedPoc: true,
      webResearchUsed: false,
      limitations: [],
    });

    await judgeFinding(makeInput(), {
      ...makeContext(),
      subagentId: "pentest-agent-worker-1-finding-judge-1",
    });

    expect(mocks.constructorArgs).toHaveBeenCalledWith(
      expect.objectContaining({
        subagentId: "pentest-agent-worker-1-finding-judge-1",
      }),
    );
  });

  it("forwards every inherited runtime field to the judge agent", async () => {
    mocks.consume.mockResolvedValue({
      valid: false,
      findingType: "not_a_vulnerability",
      confidence: 0.9,
      reasoning: "no",
      concerns: [],
    });
    const inherited = Object.fromEntries(
      Object.keys(inheritRuntime({})).map((key) => [key, { sentinel: key }]),
    );

    await judgeFinding(makeInput(), { ...makeContext(), ...inherited });

    const args = mocks.constructorArgs.mock.calls[0]?.[0];
    for (const [key, value] of Object.entries(inherited))
      expect(args?.[key], key).toBe(value);
  });

  it("leaves the claim inconclusive, not contradicted, when the judge agent fails", async () => {
    mocks.consume.mockRejectedValue(new Error("provider overloaded"));

    const result = await judgeFinding(makeInput(), makeContext());

    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "judge-unavailable",
    });
    expect(result.observation).toBeUndefined();
    expect(result.valid).toBe(false);
    expect(result.findingType).toBe("informational");
    expect(result.confidence).toBe(0.4);
    expect(result.reasoning).toContain("nothing contradicted it");
    expect(result.concerns).toEqual(
      expect.arrayContaining([
        expect.stringContaining("infrastructure failed"),
      ]),
    );
    expect(result.error?.message).toBe("provider overloaded");
  });

  it.each([
    Object.assign(new Error("The operation was aborted"), {
      name: "AbortError",
    }),
    Object.assign(new Error("signal timed out"), { name: "TimeoutError" }),
    new Error("Judge step timed out after 120s"),
  ])("records a judge timeout as inconclusive: $message", (error) => {
    expect(createJudgeFailureResult(error, "test-model")).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "judge-timeout",
      valid: false,
    });
  });

  it("creates explicit unverified rejection diagnostics", () => {
    const result = createJudgeFailureResult(
      Object.assign(new Error("rate limited"), { status: 429 }),
      "test-model",
    );

    expect(result.valid).toBe(false);
    expect(result.confidence).toBeLessThan(0.5);
    expect(result.error?.message).toContain("[status=429]");
    expect(result.limitations?.[0]).toContain("No independent judge");
  });
});
