import { tool } from "ai";
import { z } from "zod";
import type { ToolContext } from "./types";

export const stopAgentSpec = {
  description:
    "Stop a running agent you started, when its work is no longer needed or it has gone off track. Its completion, marked stopped, is delivered to you as a message; do not poll or sleep waiting for it.",
  input: z.object({
    sessionId: z.string().min(1).describe("The running agent to stop"),
    toolCallDescription: z
      .string()
      .describe(
        "A concise, human-readable description of what this tool call is doing",
      ),
  }),
};

export function stopAgent(ctx: ToolContext) {
  return tool({
    description: stopAgentSpec.description,
    inputSchema: stopAgentSpec.input,
    execute: async ({ sessionId }) => {
      const spawner = ctx.subagentSpawner;
      if (!spawner?.cancelLive)
        return {
          success: false,
          error: "unavailable",
          message:
            "Stopping an agent is not available in this run. Do not retry; continue without it.",
        };
      const stopped = spawner.cancelLive(
        ctx.subagentId ?? ctx.session.id,
        sessionId,
      );
      return stopped.length
        ? { success: true, sessionId }
        : {
            success: false,
            error: "not_found",
            message: `No running agent ${sessionId} that you started.`,
          };
    },
  });
}
