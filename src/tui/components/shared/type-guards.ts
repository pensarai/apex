/**
 * Type Guards for Display Messages
 *
 * TypeScript helpers for safely narrowing DisplayMessage types.
 * Eliminates `(m as any).status` casts throughout the codebase which agents love to use.
 */

import type {
  DisplayMessage,
  SubagentLogEntry,
  ToolStatus,
  WorkflowData,
} from "../agent-display";

export interface ToolDisplayMessage {
  role: "tool";
  content: string | unknown[];
  createdAt: Date;
  toolCallId: string;
  toolName: string;
  args?: Record<string, unknown>;
  result?: unknown;
  status: ToolStatus;
  logs?: string[];
  subagentLogs?: Record<string, SubagentLogEntry>;
  workflowData?: WorkflowData;
}

/**
 * Type guard for tool messages.
 * Narrows DisplayMessage to ToolDisplayMessage with full type safety.
 */
export function isToolMessage(msg: DisplayMessage): msg is ToolDisplayMessage {
  return (
    msg.role === "tool" &&
    typeof msg.toolCallId === "string" &&
    typeof msg.toolName === "string" &&
    typeof msg.status === "string"
  );
}
