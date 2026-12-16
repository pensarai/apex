import { tool } from "ai";
import { resolveBackends } from "../backends/resolve";
import type { ToolContext } from "../types";
import { SESSIONS_UNAVAILABLE, searchSessionsSpec } from "./spec";

export function searchSessions(ctx: ToolContext) {
  return tool({
    description: searchSessionsSpec.description,
    inputSchema: searchSessionsSpec.input,
    execute: async ({ scope, query, cursor }) => {
      const sessions = resolveBackends(ctx).sessions;
      if (!sessions) return SESSIONS_UNAVAILABLE;
      return sessions.search(scope, query, cursor);
    },
  });
}
