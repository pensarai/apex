import { tool } from "ai";
import { resolveBackends } from "../backends/resolve";
import type { ToolContext } from "../types";
import { readSessionSpec, SESSIONS_UNAVAILABLE } from "./spec";

export function readSession(ctx: ToolContext) {
  return tool({
    description: readSessionSpec.description,
    inputSchema: readSessionSpec.input,
    execute: async ({ sessionId, before, limit, full, types }) => {
      const sessions = resolveBackends(ctx).sessions;
      if (!sessions) return SESSIONS_UNAVAILABLE;
      return sessions.read({ sessionId }, { before, limit, full, types });
    },
  });
}
