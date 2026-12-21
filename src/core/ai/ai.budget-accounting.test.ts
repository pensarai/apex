import {
  APICallError,
  type LanguageModelV3GenerateResult,
  type LanguageModelV3StreamPart,
  type LanguageModelV3StreamResult,
  type LanguageModelV3Usage,
} from "@ai-sdk/provider";
import { type ModelMessage, simulateReadableStream, stepCountIs } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { createRunInferenceRecorder } from "../runtime/runInference";
import type { RunModelStore } from "../runtime/runModelStore";
import { estimateMessageTokens } from "./contextManagement";
import type { InferenceAttempt } from "./inference-attempt";
import {
  attemptTotals,
  constrainedWindowProviders,
  createUsageLedger,
} from "./testfixtures/usageLedger";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const {
  streamResponse,
  runWithStepContext,
  LatestUserMessageExceedsContextError,
} = await import("./ai");

const MODEL = "custom:fx:m";
const isSummary = (prompt: unknown) =>
  JSON.stringify(prompt).includes("Compact this conversation");
const SMALL = 20_000;
const usage = (input: number, output: number): LanguageModelV3Usage => ({
  inputTokens: { total: input, noCache: input, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: output, text: output, reasoning: undefined },
});
const unreported: LanguageModelV3Usage = {
  inputTokens: {
    total: undefined,
    noCache: undefined,
    cacheRead: undefined,
    cacheWrite: undefined,
  },
  outputTokens: { total: undefined, text: undefined, reasoning: undefined },
};

function stream(
  parts: LanguageModelV3StreamPart[],
  stepUsage: LanguageModelV3Usage,
  reason: "stop" | "tool-calls",
): LanguageModelV3StreamResult {
  return {
    stream: simulateReadableStream({
      chunks: [
        { type: "stream-start", warnings: [] },
        ...parts,
        {
          type: "finish",
          finishReason: { unified: reason, raw: reason },
          usage: stepUsage,
        },
      ],
    }),
  };
}
const textStep = (text: string, stepUsage: LanguageModelV3Usage) =>
  stream(
    [
      { type: "text-start", id: "t" },
      { type: "text-delta", id: "t", delta: text },
      { type: "text-end", id: "t" },
    ],
    stepUsage,
    "stop",
  );
const probeStep = (input: string, stepUsage: LanguageModelV3Usage) =>
  stream(
    [{ type: "tool-call", toolCallId: "tc_probe", toolName: "probe", input }],
    stepUsage,
    "tool-calls",
  );
const repaired = (input: string): LanguageModelV3GenerateResult => ({
  content: [{ type: "text", text: input }],
  finishReason: { unified: "stop", raw: "stop" },
  usage: usage(30, 3),
  warnings: [],
});
const overloaded = () =>
  new APICallError({
    message: "529 overloaded",
    url: "https://provider.test/v1",
    requestBodyValues: {},
    statusCode: 529,
    isRetryable: true,
  });

function attemptStore() {
  const settled: InferenceAttempt[] = [];
  const store = {
    startModelAttempt: async () => {},
    observeModelToolCall: async () => {},
    settleModelAttempt: async (_r: string, _e: string, a: InferenceAttempt) => {
      settled.push(a);
    },
    recordRetry: async () => {},
    listModelAttempts: async () => [],
    listRetries: async () => [],
  } as unknown as RunModelStore;
  return {
    settled,
    recorder: createRunInferenceRecorder({
      runId: "run_budget",
      executionAttemptId: "exec_00000000-0000-4000-8000-000000000001",
      store,
    }),
  };
}

const probe = () => {
  const execute = vi.fn(async (_input: { target: string }) => "probed");
  return {
    execute,
    tools: {
      probe: { inputSchema: z.object({ target: z.string() }), execute },
    },
  };
};

async function run(
  opts: Partial<Parameters<typeof streamResponse>[0]>,
  ledger: ReturnType<typeof createUsageLedger>,
  sessionId = "ses_parent",
) {
  return runWithStepContext(
    { sessionId, usageSink: ledger.recorder },
    async () => {
      const response = streamResponse({
        prompt: "probe the target",
        model: MODEL,
        silent: true,
        sessionId,
        stopWhen: stepCountIs(5),
        authConfig: { customProviders: constrainedWindowProviders(200_000) },
        ...opts,
      } as Parameters<typeof streamResponse>[0]);
      for await (const _part of response.fullStream) {
        /* drain */
      }
      return response;
    },
  );
}

beforeEach(() => {
  state.model = undefined;
});

describe("parent budget accounting", () => {
  it("reconciles retries, repairs and missing usage to the parent total", async () => {
    const ledger = createUsageLedger();
    const attempts = attemptStore();
    const { tools, execute } = probe();
    const doStream = vi
      .fn()
      .mockRejectedValueOnce(overloaded())
      .mockResolvedValueOnce(probeStep('{"target":12345}', usage(100, 10)))
      .mockResolvedValueOnce(textStep("done", unreported));
    state.model = new MockLanguageModelV3({
      modelId: "m",
      doStream,
      doGenerate: async () => repaired('{"target":"repaired"}'),
    });

    await run({ tools, inferenceRecorder: attempts.recorder }, ledger);
    await attempts.recorder.flush();

    expect(execute).toHaveBeenCalledWith(
      { target: "repaired" },
      expect.anything(),
    );
    const fromAttempts = attemptTotals(attempts.settled);
    expect(ledger.totals()).toEqual({ input: 130, output: 13 });
    expect({ input: fromAttempts.input, output: fromAttempts.output }).toEqual(
      ledger.totals(),
    );
    expect(ledger.missing()).toHaveLength(1);
    expect(
      fromAttempts.unreported.filter((a) => a.lifecycle === "completed"),
    ).toHaveLength(1);
  });

  it("does not double charge a replayed run", async () => {
    const ledger = createUsageLedger();
    const play = async () => {
      state.model = new MockLanguageModelV3({
        modelId: "m",
        doStream: async () => textStep("done", usage(50, 5)),
      });
      await run({}, ledger);
    };
    await play();
    await play();
    expect(ledger.delivered()).toBe(2);
    expect(ledger.totals()).toEqual({ input: 50, output: 5 });
  });

  it("charges a child call and the summary to the parent sink", async () => {
    const ledger = createUsageLedger();
    state.model = new MockLanguageModelV3({
      modelId: "m",
      doStream: async (options) =>
        isSummary(options.prompt)
          ? textStep("sum", usage(70, 7))
          : textStep("done", usage(20, 2)),
    });
    await run(
      {
        messages: [
          { role: "user", content: "go" },
          { role: "assistant", content: "p".repeat(100_000) },
          { role: "user", content: "continue" },
        ],
        harness: "general",
        authConfig: { customProviders: constrainedWindowProviders(SMALL) },
      } as Partial<Parameters<typeof streamResponse>[0]>,
      ledger,
    );
    await runWithStepContext({ sessionId: "ses_child" }, () =>
      run({}, ledger, "ses_child"),
    );
    const sessions = ledger.entries().map((e) => e.context?.sessionId);
    expect(sessions).toContain("ses_child");
    expect(ledger.totals()).toEqual({ input: 70 + 20 + 20, output: 7 + 2 + 2 });
  });
});

describe("constrained windows", () => {
  it("sends only requests that fit a small window, including the repaired call", async () => {
    const ledger = createUsageLedger();
    const { tools, execute } = probe();
    const sent: number[] = [];
    const doStream = vi.fn(async (options: { prompt: unknown }) => {
      if (!isSummary(options.prompt))
        sent.push(
          estimateMessageTokens(options.prompt as unknown as ModelMessage[]),
        );
      if (isSummary(options.prompt)) return textStep("sum", usage(10, 1));
      return sent.length === 1
        ? probeStep('{"target":12345}', usage(10, 1))
        : textStep("done", usage(10, 1));
    });
    state.model = new MockLanguageModelV3({
      modelId: "m",
      doStream,
      doGenerate: async () => repaired('{"target":"repaired"}'),
    });
    await run(
      {
        tools,
        messages: [
          { role: "user", content: "go" },
          { role: "assistant", content: "p".repeat(100_000) },
          { role: "user", content: "probe the target" },
        ],
        authConfig: { customProviders: constrainedWindowProviders(SMALL) },
      },
      ledger,
    );
    expect(execute).toHaveBeenCalledTimes(1);
    expect(sent.length).toBeGreaterThan(0);
    for (const tokens of sent) expect(tokens).toBeLessThan(SMALL);
  });

  it("returns a typed result instead of sending a request the window cannot hold", async () => {
    const ledger = createUsageLedger();
    const mainCalls: unknown[] = [];
    const doStream = vi.fn(async (options: { prompt: unknown }) => {
      if (!isSummary(options.prompt)) mainCalls.push(options.prompt);
      return textStep("sum", usage(1, 1));
    });
    state.model = new MockLanguageModelV3({ modelId: "m", doStream });
    const result = run(
      {
        harness: "general",
        messages: [
          { role: "user", content: "go" },
          { role: "assistant", content: "x" },
          { role: "user", content: "q".repeat(100_000) },
        ],
        authConfig: { customProviders: constrainedWindowProviders(SMALL) },
      } as Partial<Parameters<typeof streamResponse>[0]>,
      ledger,
    );
    await expect(result).rejects.toBeInstanceOf(
      LatestUserMessageExceedsContextError,
    );
    expect(mainCalls).toEqual([]);
  });
});
