import type { ToolResultPart, ToolSet } from "ai";
import type { AgentToolProtocolPreference } from "../ai/modelRuntime";
import { defaultModelOutput } from "./recordedTools";

type ModelOutput = ToolResultPart["output"];
type ConvertibleTool = {
  readonly [key: string]: unknown;
  execute?: unknown;
  toModelOutput?: (call: {
    toolCallId: string;
    input: unknown;
    output: unknown;
  }) => ModelOutput | PromiseLike<ModelOutput>;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function withId(toolCallId: string, output: ModelOutput): ModelOutput {
  const label = `toolCallId: ${toolCallId}`;
  switch (output.type) {
    case "text":
    case "error-text":
      return { ...output, value: `${label}\n${output.value}` };
    case "json":
    case "error-json":
      return {
        ...output,
        value: isRecord(output.value)
          ? { ...output.value, toolCallId }
          : { toolCallId, result: output.value },
      };
    case "content":
      return {
        ...output,
        value: [{ type: "text", text: label }, ...output.value],
      };
    default:
      return output;
  }
}

/** Shows each executed call's toolCallId in the result the model reads, so it can cite the call. */
export function withToolCallIds(tools: ToolSet): ToolSet {
  return Object.fromEntries(
    Object.entries(tools).map(([name, entry]) => {
      const tool = entry as ConvertibleTool;
      if (typeof tool?.execute !== "function") return [name, entry];
      const convert = tool.toModelOutput?.bind(tool);
      const execute = tool.execute as (
        input: unknown,
        options: { toolCallId: string },
      ) => unknown;
      return [
        name,
        {
          ...tool,
          // A thrown failure reaches the model without toModelOutput, so label it here.
          // A streaming tool returns an iterable, which is passed through untouched.
          execute: (input: unknown, options: { toolCallId: string }) => {
            const label = (error: unknown) => {
              if (error instanceof Error) {
                try {
                  error.message = `toolCallId: ${options.toolCallId}\n${error.message}`;
                } catch {
                  // Read-only message (e.g. DOMException from AbortSignal) — rethrow unchanged.
                }
              }
              return error;
            };
            let result: unknown;
            try {
              result = execute.call(tool, input, options);
            } catch (error) {
              throw label(error);
            }
            if (isPromiseLike(result)) {
              return Promise.resolve(result).catch((error: unknown) => {
                throw label(error);
              });
            }
            return result;
          },
          toModelOutput: async (call: {
            toolCallId: string;
            input: unknown;
            output: unknown;
          }) =>
            withId(
              call.toolCallId,
              convert ? await convert(call) : defaultModelOutput(call.output),
            ),
        },
      ];
    }),
  ) as ToolSet;
}

/** Code mode returns nested results inside an exec cell, where they carry no citable ID, so a citing agent runs its tools directly. */
export function citingToolProtocol(
  citesToolCalls: boolean | undefined,
  preference: AgentToolProtocolPreference | undefined,
): AgentToolProtocolPreference | undefined {
  return citesToolCalls ? "direct" : preference;
}
