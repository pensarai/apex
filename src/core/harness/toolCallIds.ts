import type { ToolResultPart, ToolSet } from "ai";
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
          ? { toolCallId, ...output.value }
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
      return [
        name,
        {
          ...tool,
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
