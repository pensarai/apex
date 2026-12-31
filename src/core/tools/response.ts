import { type ToolExecutionOptions, tool } from "ai";
import { z } from "zod";

export const RESPONSE_TOOL_NAME = "response" as const;

/** Returns feedback for the model when the response is refused, or undefined to accept it. */
export type ResponseValidator = (
  result: unknown,
) => string | undefined | Promise<string | undefined>;

/**
 * Create a structured response tool that captures the agent's final output.
 *
 * When the agent calls this tool, `onResult` fires with the validated
 * response data. Pair with `hasToolCall("response")` as a stop condition
 * to end the agent run and extract the result.
 */
export function createResponseTool(
  responseSchema: z.ZodSchema,
  onResult: (result: unknown, options: ToolExecutionOptions) => void,
  validateResult?: ResponseValidator,
) {
  return tool({
    description: validateResult
      ? "Submit your final structured response. If validation returns feedback, correct the response using the full investigation in this conversation and submit again; the run ends only after validation succeeds."
      : `Submit your final structured response. Call this ONCE when you have completed your task and assembled all results. This ends your run — make sure all data is included.`,
    inputSchema: z.object({
      result: responseSchema,
    }),
    execute: async ({ result }, options) => {
      const feedback = await validateResult?.(result);
      if (feedback) return { success: false, message: feedback };
      onResult(result, options);
      return { success: true, message: "Response submitted." };
    },
  });
}
