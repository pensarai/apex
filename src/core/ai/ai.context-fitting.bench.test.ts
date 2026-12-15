import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { simulateReadableStream, stepCountIs, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { expect, it, vi } from "vitest";
import { z } from "zod";

const state = vi.hoisted(() => ({
  model: undefined as MockLanguageModelV3 | undefined,
}));
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse } = await import("./ai");

const STEPS = 200;
// Mostly small results, a few large ones; the 80K one echoes its script first.
const SIZES = [1_500, 3_000, 6_000, 12_000, 2_500, 30_000, 4_000, 80_000];
const usage = {
  inputTokens: { total: 10, noCache: 10, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 5, text: 5, reasoning: undefined },
};

function rawResult(step: number): string {
  const size = SIZES[step % SIZES.length]!;
  return `${"x".repeat(size)} STATUS-${step}`;
}

function commonPrefix(a: string, b: string): number {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return i;
}

// Run with APEX_CONTEXT_BENCH=1 to print the metrics.
it("keeps the newest tool result readable and the prompt prefix stable through a long tool loop", async () => {
  const root = mkdtempSync(join(tmpdir(), "apex-context-fitting-bench-"));
  const prompts: string[] = [];
  const requests: string[] = [];
  let summaries = 0;
  let step = 0;
  state.model = new MockLanguageModelV3({
    doStream: async (options) => {
      // Tool definitions lead every request, as providers cache them.
      const prompt = JSON.stringify([options.tools, options.prompt]);
      const summary = prompt.includes("Compact this conversation");
      requests.push(prompt);
      if (summary) summaries++;
      else prompts.push(prompt);
      const toolStep = !summary && step < STEPS;
      const chunks: LanguageModelV3StreamPart[] = toolStep
        ? [
            {
              type: "tool-call",
              toolCallId: `probe-${step}`,
              toolName: "probe",
              input: JSON.stringify({ step: step++ }),
            },
          ]
        : [
            { type: "text-start", id: "t" },
            {
              type: "text-delta",
              id: "t",
              delta: summary ? "progress" : "done",
            },
            { type: "text-end", id: "t" },
          ];
      chunks.push({
        type: "finish",
        finishReason: {
          unified: toolStep ? "tool-calls" : "stop",
          raw: toolStep ? "tool-calls" : "stop",
        },
        usage,
      });
      return { stream: simulateReadableStream({ chunks }) };
    },
  });
  try {
    const response = streamResponse({
      model: "custom:fixture:opus",
      prompt: "Run the synthetic probes and finish.",
      system: "s".repeat(20_000),
      tools: {
        probe: tool({
          description: "d".repeat(80_000),
          inputSchema: z.object({ step: z.number() }),
          execute: async ({ step }) => rawResult(step),
        }),
      },
      authConfig: {
        customProviders: {
          fixture: {
            baseUrl: "https://example.invalid/v1",
            models: [
              { id: "opus", contextLength: 200_000, maxOutputTokens: 128_000 },
            ],
          },
        },
      },
      sessionPath: root,
      silent: true,
      stopWhen: stepCountIs(1_000),
    });
    for await (const _part of response.fullStream) {
      /* Drain the provider stream. */
    }

    let truncated = 0;
    let statusHidden = 0;
    for (let i = 1; i < prompts.length; i++) {
      const prompt = prompts[i]!;
      if (i - 1 >= STEPS) continue;
      if (!prompt.includes(rawResult(i - 1))) truncated++;
      if (!prompt.includes(`STATUS-${i - 1}`)) statusHidden++;
    }
    // Every request, summaries included, reads from cache what it shares with the one before.
    let cached = 0;
    let input = 0;
    for (let i = 0; i < requests.length; i++) {
      cached += i ? commonPrefix(requests[i - 1]!, requests[i]!) : 0;
      input += requests[i]!.length;
    }
    const metrics = {
      steps: prompts.length - 1,
      summaries,
      newestTruncated: truncated,
      newestStatusHidden: statusHidden,
      inputChars: input,
      cacheReadShare: Number((cached / input).toFixed(3)),
      uncachedChars: input - cached,
      // Anthropic pricing: cache writes 1.25x, cache reads 0.1x of base input.
      inputCost: Math.round(1.25 * (input - cached) + 0.1 * cached),
    };
    if (process.env.APEX_CONTEXT_BENCH === "1")
      console.log("CONTEXT_FITTING_BENCH", JSON.stringify(metrics));

    // Only results over the per-result bound are cut, and never their end.
    expect(truncated).toBe(STEPS / SIZES.length);
    expect(statusHidden).toBe(0);
    expect(summaries).toBeGreaterThan(0);
    expect(metrics.cacheReadShare).toBeGreaterThan(0.9);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
