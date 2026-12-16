import { tool } from "ai";
import { resolveBackends } from "../backends/resolve";
import type { ToolContext } from "../types";
import { listSessionsSpec, SESSIONS_UNAVAILABLE } from "./spec";

export function listSessions(ctx: ToolContext) {
  return tool({
    description: listSessionsSpec.description,
    inputSchema: listSessionsSpec.input,
    execute: async ({ parentId, cursor, limit }) => {
      const sessions = resolveBackends(ctx).sessions;
      if (!sessions) return SESSIONS_UNAVAILABLE;
      return sessions.list({ parentId }, { cursor, limit });
    },
  });
}
