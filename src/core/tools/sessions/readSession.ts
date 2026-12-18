import { tool } from "ai";
import { resolveBackends } from "../backends/resolve";
import type { ToolContext } from "../types";
import { readSessionSpec, SESSIONS_UNAVAILABLE } from "./spec";

const MAX_CONSECUTIVE_NOT_FOUND = 3;

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (("name" in error && error.name === "NotFoundError") ||
      ("code" in error && error.code === "NOT_FOUND") ||
      ("status" in error && error.status === 404) ||
      ("message" in error && error.message === "Session not found"))
  );
}

export function readSession(ctx: ToolContext) {
  const consecutiveMisses = new Map<string, number>();
  return tool({
    description: readSessionSpec.description,
    inputSchema: readSessionSpec.input,
    execute: async ({ sessionId, before, limit, full, types }) => {
      const sessions = resolveBackends(ctx).sessions;
      if (!sessions) return SESSIONS_UNAVAILABLE;
      try {
        const page = await sessions.read(
          { sessionId },
          { before, limit, full, types },
        );
        consecutiveMisses.delete(sessionId);
        return page;
      } catch (error) {
        if (!isNotFound(error)) {
          consecutiveMisses.delete(sessionId);
          throw error;
        }
        const count = (consecutiveMisses.get(sessionId) ?? 0) + 1;
        consecutiveMisses.set(sessionId, count);
        if (count < MAX_CONSECUTIVE_NOT_FOUND) throw error;
        return {
          success: false,
          error: "session_not_found",
          sessionId,
          message: "Session not found. Do not retry this session ID.",
        } as const;
      }
    },
  });
}
