import { tool } from "ai";
import { describe, expect, it } from "vitest";
import { z } from "zod";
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
