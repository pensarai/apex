import { tool } from "ai";
import { z } from "zod";
import { STOP_CONFIRM_TIMEOUT_MS } from "../harness/subagentSpawner";
import type { ToolContext } from "./types";

export const stopAgentSpec = {
  description:
    "Stop a running agent you started, when its work is no longer needed or it has gone off track. Waits briefly for it to stop. Its completion, marked stopped, is delivered to you as a message; do not poll or sleep waiting for it. To wait for it, end your step with no tool call; your run sleeps until the next message arrives.",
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
      const parentId = ctx.subagentId ?? ctx.session.id;
      if (spawner?.stop) {
        const { status } = await spawner.stop(parentId, sessionId, "parent");
        if (status === "not_found") return notFound(sessionId);
        return status === "stopping"
          ? {
              success: true,
              status,
              sessionId,
              message: `It did not confirm within ${STOP_CONFIRM_TIMEOUT_MS / 1000} s. Its completion will still be delivered; a command it started may still be finishing, so do not assume it did not run.`,
            }
          : { success: true, status, sessionId };
      }
      if (!spawner?.cancelLive)
        return {
          success: false,
          error: "unavailable",
          message:
            "Stopping an agent is not available in this run. Do not retry; continue without it.",
        };
      const stopped = spawner.cancelLive(parentId, sessionId);
      return stopped.length
        ? { success: true, sessionId }
        : notFound(sessionId);
    },
  });
}

function notFound(sessionId: string) {
  return {
    success: false,
    error: "not_found",
    message: `No running agent ${sessionId} that you started.`,
  };
}
