import { type ToolResultPart, tool } from "ai";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { ToolExecutionRecorder } from "../runtime/runToolStore";
import { wrapRecordedTools } from "./recordedTools";
import { citingToolProtocol, withToolCallIds } from "./toolCallIds";

type Converter = (call: {
  toolCallId: string;
  input: unknown;
  output: unknown;
}) => Promise<unknown>;

function modelOutput(entry: unknown, output: unknown) {
  return (entry as { toModelOutput: Converter }).toModelOutput({
    toolCallId: "tooluse_abc",
    input: {},
    output,
  });
}

describe("withToolCallIds", () => {
  const plain = tool({
    inputSchema: z.object({}),
    execute: async () => ({ status: 200 }),
  });

  it("puts the call id in a JSON result the model reads", async () => {
    const { plain: wrapped } = withToolCallIds({ plain });
    await expect(modelOutput(wrapped, { status: 200 })).resolves.toEqual({
      type: "json",
      value: { toolCallId: "tooluse_abc", status: 200 },
    });
  });

  it("prefixes a text result and keeps the tool's own conversion", async () => {
    const converted = tool({
      inputSchema: z.object({}),
      execute: async () => "raw",
      toModelOutput: ({ output }) => ({
        type: "text",
        value: `converted ${String(output)}`,
      }),
    });
    const { converted: wrapped } = withToolCallIds({ converted });
    await expect(modelOutput(wrapped, "raw")).resolves.toEqual({
      type: "text",
      value: "toolCallId: tooluse_abc\nconverted raw",
    });
  });

  it("prepends a text block to content results", async () => {
    const contentTool = tool({
      inputSchema: z.object({}),
      execute: async () => "img",
      toModelOutput: () => ({
        type: "content",
        value: [{ type: "text", text: "screenshot" }],
      }),
    });
    const { contentTool: wrapped } = withToolCallIds({ contentTool });
    await expect(modelOutput(wrapped, "img")).resolves.toEqual({
      type: "content",
      value: [
        { type: "text", text: "toolCallId: tooluse_abc" },
        { type: "text", text: "screenshot" },
      ],
    });
  });

  it("wraps a non-object JSON value instead of dropping it", async () => {
    const { plain: wrapped } = withToolCallIds({ plain });
    await expect(modelOutput(wrapped, [1, 2])).resolves.toEqual({
      type: "json",
      value: { toolCallId: "tooluse_abc", result: [1, 2] },
    });
  });

  it("keeps the real call id when the payload has its own toolCallId", async () => {
    const { plain: wrapped } = withToolCallIds({ plain });
    await expect(
      modelOutput(wrapped, { toolCallId: "spoofed", status: 200 }),
    ).resolves.toEqual({
      type: "json",
      value: { toolCallId: "tooluse_abc", status: 200 },
    });
  });

  it("labels a thrown tool failure with its call id", async () => {
    const failing = tool({
      inputSchema: z.object({}),
      execute: async (): Promise<string> => {
        throw new Error("connection refused");
      },
    });
    const { failing: wrapped } = withToolCallIds({ failing });
    await expect(
      (
        wrapped as unknown as {
          execute: (input: unknown, options: unknown) => Promise<unknown>;
        }
      ).execute({}, { toolCallId: "tooluse_abc", messages: [] }),
    ).rejects.toThrow("toolCallId: tooluse_abc\nconnection refused");
  });

  it("rethrows read-only DOMException errors without masking them with a TypeError", async () => {
    const abortError = new DOMException(
      "The operation was aborted.",
      "AbortError",
    );
    const cancelled = tool({
      inputSchema: z.object({}),
      execute: async (): Promise<string> => {
        throw abortError;
      },
    });
    const { cancelled: wrapped } = withToolCallIds({ cancelled });
    await expect(
      (
        wrapped as unknown as {
          execute: (input: unknown, options: unknown) => Promise<unknown>;
        }
      ).execute({}, { toolCallId: "tooluse_abc", messages: [] }),
    ).rejects.toBe(abortError);
  });

  it("passes a streaming tool's iterable through, so the SDK still runs it", async () => {
    async function* stream() {
      yield "partial";
      yield "done";
    }
    const streaming = tool({
      inputSchema: z.object({}),
      execute: () => stream(),
    });
    const { streaming: wrapped } = withToolCallIds({ streaming });
    const result = (
      wrapped as unknown as {
        execute: (input: unknown, options: unknown) => unknown;
      }
    ).execute({}, { toolCallId: "tooluse_abc", messages: [] });
    expect(typeof (result as AsyncIterable<string>)[Symbol.asyncIterator]).toBe(
      "function",
    );
    const chunks: string[] = [];
    for await (const chunk of result as AsyncIterable<string>)
      chunks.push(chunk);
    expect(chunks).toEqual(["partial", "done"]);
  });

  it("preserves citation IDs in settled receipts when wrapped before wrapRecordedTools", async () => {
    let settled: ToolResultPart["output"] | undefined;
    const recorder: ToolExecutionRecorder = {
      beforeExecute: vi.fn(async () =>
        settled
          ? { kind: "reuse" as const, output: settled }
          : { kind: "execute" as const },
      ),
      settle: vi.fn(async (_id, output) => {
        settled = output;
      }),
      unknown: vi.fn(async () => {}),
      flush: vi.fn(async () => {}),
    };
    const wrapped = wrapRecordedTools(withToolCallIds({ plain }), recorder);
    const probe = wrapped.plain as unknown as {
      execute: (input: unknown, options: unknown) => Promise<unknown>;
      toModelOutput: Converter;
    };

    await probe.execute({}, { toolCallId: "tooluse_rec", messages: [] });
    expect(settled).toEqual({
      type: "json",
      value: { status: 200, toolCallId: "tooluse_rec" },
    });

    // Simulate recovery replay reusing the settled receipt.
    const replayed = wrapRecordedTools(withToolCallIds({ plain }), recorder);
    const replayedProbe = replayed.plain as unknown as {
      execute: (input: unknown, options: unknown) => Promise<unknown>;
      toModelOutput: Converter;
    };
    const raw = await replayedProbe.execute(
      {},
      { toolCallId: "tooluse_rec", messages: [] },
    );
    await expect(
      replayedProbe.toModelOutput({
        toolCallId: "tooluse_rec",
        input: {},
        output: raw,
      }),
    ).resolves.toEqual({
      type: "json",
      value: { status: 200, toolCallId: "tooluse_rec" },
    });
  });

  it("runs a citing agent's tools directly, since code-mode results carry no citable ID", () => {
    expect(citingToolProtocol(true, "schema-code")).toBe("direct");
    expect(citingToolProtocol(true, undefined)).toBe("direct");
    expect(citingToolProtocol(false, "schema-code")).toBe("schema-code");
    expect(citingToolProtocol(undefined, undefined)).toBeUndefined();
  });

  it("leaves tools without execute untouched", () => {
    const schemaOnly = { inputSchema: z.object({}) };
    expect(withToolCallIds({ schemaOnly } as never).schemaOnly).toBe(
      schemaOnly,
    );
  });
});
