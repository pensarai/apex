import { tool } from "ai";
import { resolveBackends } from "./backends/resolve";
import { SESSIONS_UNAVAILABLE, sendMessageSpec } from "./sessions/spec";
import type { ToolContext } from "./types";

export function sendMessage(ctx: ToolContext) {
  return tool({
    description: sendMessageSpec.description,
    inputSchema: sendMessageSpec.input,
    execute: async ({ sessionId, text, kind, requestId }) => {
      const sessions = resolveBackends(ctx).sessions;
      if (!sessions) return SESSIONS_UNAVAILABLE;
      const sent = requestId
        ? await sessions.send({ sessionId }, text, kind, { requestId })
        : await sessions.send({ sessionId }, text, kind);
      return "refused" in sent
        ? { success: false, error: "refused", message: sent.refused }
        : { success: true, ...sent };
    },
  });
}
