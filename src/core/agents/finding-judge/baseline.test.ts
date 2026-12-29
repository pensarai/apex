import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { describe, expect, it, vi } from "vitest";
import { judgeFinding } from "../../findings/judge";
import { createAgentFromConfig } from "../../harness/agentRunner";
import type { SessionInfo } from "../../session";
import fixtures from "./baseline.fixtures.json";
import { FindingJudgeOutputSchema } from "./types";

vi.mock("../../harness/agentRunner", { spy: true });

type Fixture = (typeof fixtures)[number];
type Runtime = Parameters<typeof judgeFinding>[1];

function toolCall(toolCallId: string, toolName: string, input: object) {
  return {
    type: "tool-call" as const,
    toolCallId,
    toolName,
    input: JSON.stringify(input),
  };
}

async function replay(fixture: Fixture, interrupt = false) {
  const rootPath = mkdtempSync(join(tmpdir(), "judge-baseline-"));
  const sessionRoot = join(rootPath, "session");
  const modelCalls = vi.fn();
  const read = vi.fn(async (path: string) => {
    expect(path).toBe(fixture.record.input.path);
    return fixture.record.output;
  });
  const abort = new AbortController();
  const usage = { input: 0, output: 0 };
  const model = new MockLanguageModelV3({
    doStream: async () => {
      modelCalls();
      const reading = modelCalls.mock.calls.length === 1;
      if (!reading && interrupt) {
        abort.abort(new DOMException("Synthetic interruption", "AbortError"));
        throw abort.signal.reason;
      }
      const answer = FindingJudgeOutputSchema.parse({
        ...fixture.scripted,
        valid: fixture.scripted.decision === "confirmed",
        findingType:
          fixture.scripted.decision === "confirmed"
            ? "vulnerability"
            : "informational",
        reasoning: "The audit snapshot is the independent source of evidence.",
        concerns: [],
        verificationSteps: ["Read the synthetic audit snapshot."],
        toolEvidence: [],
        reproducedPoc: false,
        impactAssessment: {
          status: "not-demonstrated",
          effect: "",
          prerequisites: [],
        },
        webResearchUsed: false,
        limitations: [],
      });
      const chunks: LanguageModelV3StreamPart[] = [
        reading
          ? toolCall("audit-read", "read_file", {
              ...fixture.record.input,
              toolCallDescription: "Read the synthetic audit snapshot",
            })
          : toolCall("answer", "response", { result: answer }),
        {
          type: "finish",
          finishReason: { unified: "tool-calls", raw: "tool_use" },
          usage: {
            inputTokens: {
              total: fixture.usage.input,
              noCache: fixture.usage.input,
              cacheRead: 0,
              cacheWrite: 0,
            },
            outputTokens: {
              total: fixture.usage.output,
              text: fixture.usage.output,
              reasoning: 0,
            },
          },
        },
      ];
      usage.input += fixture.usage.input;
      usage.output += fixture.usage.output;
      return { stream: simulateReadableStream({ chunks }) };
    },
  });
  const started = performance.now();
  try {
    const result = await judgeFinding(
      {
        pocScript: "",
        pocType: "bash",
        pocOutput: { exitCode: 0, stdout: "", stderr: "" },
        claim: {
          title: "Retention enforcement is disabled in audit snapshot A",
          description:
            "The retention policy is not being enforced in snapshot A.",
          impact: "Data could outlive its retention policy.",
          evidence:
            "Unverified assertion; consult the independent audit snapshot.",
          endpoint: "audit-fixture",
        },
      },
      {
        model: "claude-haiku-4-5",
        session: {
          id: fixture.id,
          rootPath: sessionRoot,
          targets: [],
          config: { agentCwd: rootPath },
          version: "fixture",
          time: { created: 0, updated: 0 },
          logsPath: join(sessionRoot, "logs"),
          findingsPath: join(sessionRoot, "findings"),
          pocsPath: join(sessionRoot, "pocs"),
          scratchpadPath: join(sessionRoot, "scratchpad"),
        } satisfies SessionInfo,
        abortSignal: abort.signal,
        backends: {
          fs: { read },
          browser: {},
          command: {
            async *run() {
              yield { type: "end", exitCode: 1, timedOut: false };
            },
          },
        } as unknown as Runtime["backends"],
        toolProtocol: "direct",
        languageModelMiddleware: {
          specificationVersion: "v3",
          wrapStream: ({ params }) => model.doStream(params),
        },
      },
    );
    // An answer grounding would downgrade is sent back once for a re-quote.
    const requoted =
      !interrupt &&
      fixture.scripted.decision !== "inconclusive" &&
      fixture.baseline.decision === "inconclusive";
    const calls = requoted ? 3 : 2;
    expect(read).toHaveBeenCalledTimes(1);
    expect(modelCalls).toHaveBeenCalledTimes(calls);
    return { result, usage, calls, elapsedMs: performance.now() - started };
  } finally {
    const factory = vi.mocked(createAgentFromConfig);
    await Promise.all(
      factory.mock.results.map((result) =>
        result.type === "return" ? result.value.drained : undefined,
      ),
    );
    factory.mockClear();
    rmSync(rootPath, { recursive: true, force: true });
  }
}

function median(samples: number[]) {
  const sorted = samples.toSorted((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return (sorted[middle] + sorted[Math.ceil(sorted.length / 2) - 1]) / 2;
}

describe("offline Finding Judge baseline", () => {
  it("scores the labeled case set", async () => {
    const rows: {
      label: string;
      decision: string;
      correct: number;
      confidence: number;
      elapsedMs: number;
      input: number;
      output: number;
    }[] = [];
    for (const fixture of fixtures) {
      const { result, usage, calls, elapsedMs } = await replay(fixture);
      expect(result).toMatchObject(fixture.baseline);
      expect(usage).toEqual({
        input: calls * fixture.usage.input,
        output: calls * fixture.usage.output,
      });
      rows.push({
        label: fixture.label,
        decision: result.decision,
        correct: Number(result.decision === fixture.label),
        confidence: result.confidence,
        elapsedMs,
        ...usage,
      });
    }
    for (const label of new Set(rows.map((row) => row.label))) {
      const labeled = rows.filter((row) => row.label === label);
      process.stdout.write(
        `${label} accuracy: ${labeled.reduce((n, row) => n + row.correct, 0)}/${labeled.length}\n`,
      );
    }

    const buckets = [
      [0, 0.8],
      [0.8, 0.9],
      [0.9, 1],
    ];
    const mean = (samples: number[]) =>
      samples.reduce((a, b) => a + b, 0) / samples.length;
    const reliability = buckets.flatMap(([min, max]) => {
      const bucket = rows.filter(
        ({ confidence }) =>
          confidence >= min &&
          (confidence < max || (max === 1 && confidence === 1)),
      );
      return bucket.length
        ? [
            {
              min,
              max,
              count: bucket.length,
              accuracy: mean(bucket.map((row) => row.correct)),
              confidence: mean(bucket.map((row) => row.confidence)),
            },
          ]
        : [];
    });
    process.stdout.write(
      `${JSON.stringify({
        cases: rows.length,
        abstentions: rows.filter(({ decision }) => decision === "inconclusive")
          .length,
        reliability,
        medianInputTokens: median(rows.map(({ input }) => input)),
        medianOutputTokens: median(rows.map(({ output }) => output)),
        medianReplayMs: Math.round(
          median(rows.map(({ elapsedMs }) => elapsedMs)),
        ),
        billedUsd: 0,
      })}\n`,
    );
  });

  it.each(
    fixtures.filter(({ label }) => label === "inconclusive"),
  )("keeps $id inconclusive if interrupted after the audit read", async (fixture) => {
    const { result } = await replay(fixture, true);
    expect(result).toMatchObject({
      decision: "inconclusive",
      unavailableReason: "judge-timeout",
    });
    expect(result.error).toBeDefined();
  });
});
