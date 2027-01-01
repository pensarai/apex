import type { LanguageModelV3StreamPart } from "@ai-sdk/provider";
import { stepCountIs, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

const state = vi.hoisted(() => ({ model: undefined as unknown }));
vi.mock("./utils", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./utils")>()),
  getProviderModel: () => state.model,
}));

const { streamResponse } = await import("./ai");

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};

function makeStream(parts: LanguageModelV3StreamPart[]) {
  return new ReadableStream<LanguageModelV3StreamPart>({
    start(controller) {
      controller.enqueue({ type: "stream-start", warnings: [] });
      for (const p of parts) controller.enqueue(p);
      controller.enqueue({
        type: "finish",
        finishReason: { unified: "stop", raw: "stop" },
        usage,
      });
      controller.close();
    },
  });
}

describe("streamResponse final-step notice and response repair guard", () => {
  it("injects the final-step notice into the model prompt without persisting it to recorded context", async () => {
    const seenPrompts: unknown[] = [];
    const preparedSnapshots: unknown[] = [];
    let calls = 0;

    state.model = new MockLanguageModelV3({
      doStream: async (opts) => {
        calls++;
        seenPrompts.push(opts.prompt);
        if (calls === 1) {
          return {
            stream: makeStream([
              { type: "tool-input-start", id: "p1", toolName: "probe" },
              { type: "tool-input-delta", id: "p1", delta: "{}" },
              { type: "tool-input-end", id: "p1" },
              {
                type: "tool-call",
                toolCallId: "p1",
                toolName: "probe",
                input: "{}",
              },
            ]),
          };
        }
        return {
          stream: makeStream([
            { type: "text-start", id: "t1" },
            { type: "text-delta", id: "t1", delta: "done" },
            { type: "text-end", id: "t1" },
          ]),
        };
      },
    });

    const stream = streamResponse({
      model: "claude-haiku-4-5",
      system: "You are a test agent.",
      prompt: "Run test.",
      stopWhen: stepCountIs(2),
      finalStepTools: ["response", "report_error"],
      tools: {
        probe: tool({
          description: "Investigation tool",
          inputSchema: z.object({}),
          execute: async () => "ok",
        }),
        response: tool({
          description: "Submit final response",
          inputSchema: z.object({ result: z.object({ summary: z.string() }) }),
          execute: async () => "ok",
        }),
        report_error: tool({
          description: "Report error",
          inputSchema: z.object({ reason: z.string() }),
          execute: async () => "ok",
        }),
      },
      onContextPrepared: ({ messages }) => {
        preparedSnapshots.push(structuredClone(messages));
      },
      silent: true,
    });

    for await (const _part of stream.fullStream) {
      // drain
    }

    expect(seenPrompts).toHaveLength(2);
    expect(JSON.stringify(seenPrompts[0])).not.toContain(
      "This is your final step",
    );
    expect(JSON.stringify(seenPrompts[1])).toContain("This is your final step");
    expect(preparedSnapshots).toHaveLength(2);
    expect(JSON.stringify(preparedSnapshots[1])).not.toContain(
      "This is your final step",
    );
  });

  it("fails closed on the final step without invoking LLM repair for invalid response payloads (including nested optional objects like selfCheck: {})", async () => {
    for (const invalidInput of [
      "{}",
      JSON.stringify({
        result: {
          summary: "Patched SQLi",
          selfCheck: {},
        },
      }),
    ]) {
      const doGenerate = vi.fn(async () => ({
        content: [
          {
            type: "text" as const,
            text: JSON.stringify({
              result: {
                summary: "placeholder",
                selfCheck: { lint: "passed", tests: "passed" },
              },
            }),
          },
        ],
        finishReason: { unified: "stop" as const, raw: "stop" },
        usage,
        warnings: [],
      }));
      const responseExecute = vi.fn(async () => "ok");

      state.model = new MockLanguageModelV3({
        doGenerate,
        doStream: async () => ({
          stream: makeStream([
            { type: "tool-input-start", id: "c1", toolName: "response" },
            { type: "tool-input-delta", id: "c1", delta: invalidInput },
            { type: "tool-input-end", id: "c1" },
            {
              type: "tool-call",
              toolCallId: "c1",
              toolName: "response",
              input: invalidInput,
            },
          ]),
        }),
      });

      const stream = streamResponse({
        model: "claude-haiku-4-5",
        system: "You are a test agent.",
        prompt: "Run test.",
        stopWhen: stepCountIs(1),
        tools: {
          response: tool({
            description: "Submit final response",
            inputSchema: z.object({
              result: z.object({
                summary: z.string().min(1),
                selfCheck: z
                  .object({
                    lint: z.enum(["passed", "failed"]),
                    tests: z.enum(["passed", "failed"]),
                  })
                  .optional(),
              }),
            }),
            execute: responseExecute,
          }),
        },
        silent: true,
      });

      for await (const _part of stream.fullStream) {
        // drain
      }

      expect(doGenerate).not.toHaveBeenCalled();
      expect(responseExecute).not.toHaveBeenCalled();
    }
  });

  it("retries an invalid response (such as selfCheck: {}) in the main loop with full context when steps remain, without invoking doGenerate", async () => {
    const doGenerate = vi.fn(async () => {
      throw new Error("context-free repair should not be called for response");
    });
    const responseExecute = vi.fn(async (input: unknown) => input);
    const seenPrompts: unknown[] = [];
    let calls = 0;

    state.model = new MockLanguageModelV3({
      doGenerate,
      doStream: async (opts) => {
        calls++;
        seenPrompts.push(opts.prompt);
        if (calls === 1) {
          const invalidInput = JSON.stringify({
            result: { summary: "Patched SQLi", selfCheck: {} },
          });
          return {
            stream: makeStream([
              { type: "tool-input-start", id: "c1", toolName: "response" },
              { type: "tool-input-delta", id: "c1", delta: invalidInput },
              { type: "tool-input-end", id: "c1" },
              {
                type: "tool-call",
                toolCallId: "c1",
                toolName: "response",
                input: invalidInput,
              },
            ]),
          };
        }
        const validInput = JSON.stringify({
          result: {
            summary: "Patched SQLi",
            selfCheck: { lint: "passed", tests: "failed" },
          },
        });
        return {
          stream: makeStream([
            { type: "tool-input-start", id: "c2", toolName: "response" },
            { type: "tool-input-delta", id: "c2", delta: validInput },
            { type: "tool-input-end", id: "c2" },
            {
              type: "tool-call",
              toolCallId: "c2",
              toolName: "response",
              input: validInput,
            },
          ]),
        };
      },
    });

    const stream = streamResponse({
      model: "claude-haiku-4-5",
      system: "You are a test agent.",
      prompt: "Run test.",
      stopWhen: stepCountIs(2),
      tools: {
        response: tool({
          description: "Submit final response",
          inputSchema: z.object({
            result: z.object({
              summary: z.string().min(1),
              selfCheck: z
                .object({
                  lint: z.enum(["passed", "failed"]),
                  tests: z.enum(["passed", "failed"]),
                })
                .optional(),
            }),
          }),
          execute: responseExecute,
        }),
      },
      silent: true,
    });

    for await (const _part of stream.fullStream) {
      // drain
    }

    expect(doGenerate).not.toHaveBeenCalled();
    expect(calls).toBe(2);
    expect(responseExecute).toHaveBeenCalledTimes(1);
    expect(responseExecute.mock.calls[0]?.[0]).toEqual({
      result: {
        summary: "Patched SQLi",
        selfCheck: { lint: "passed", tests: "failed" },
      },
    });
  });

  it("still deterministically unwraps a JSON-stringified response.result without invoking doGenerate", async () => {
    const doGenerate = vi.fn(async () => {
      throw new Error("context-free repair should not be called for response");
    });
    const responseExecute = vi.fn(async (input: unknown) => input);
    const stringifiedInput = JSON.stringify({
      result: JSON.stringify({
        summary: "Verified fix",
        evidence: "GET /api/resource returned 403",
      }),
    });

    state.model = new MockLanguageModelV3({
      doGenerate,
      doStream: async () => ({
        stream: makeStream([
          { type: "tool-input-start", id: "c1", toolName: "response" },
          { type: "tool-input-delta", id: "c1", delta: stringifiedInput },
          { type: "tool-input-end", id: "c1" },
          {
            type: "tool-call",
            toolCallId: "c1",
            toolName: "response",
            input: stringifiedInput,
          },
        ]),
      }),
    });

    const stream = streamResponse({
      model: "claude-haiku-4-5",
      system: "You are a test agent.",
      prompt: "Run test.",
      stopWhen: stepCountIs(1),
      tools: {
        response: tool({
          description: "Submit final response",
          inputSchema: z.object({
            result: z.object({
              summary: z.string().min(1),
              evidence: z.string().min(1),
            }),
          }),
          execute: responseExecute,
        }),
      },
      silent: true,
    });

    for await (const _part of stream.fullStream) {
      // drain
    }

    expect(doGenerate).not.toHaveBeenCalled();
    expect(responseExecute).toHaveBeenCalledTimes(1);
    expect(responseExecute.mock.calls[0]?.[0]).toEqual({
      result: {
        summary: "Verified fix",
        evidence: "GET /api/resource returned 403",
      },
    });
  });
});
