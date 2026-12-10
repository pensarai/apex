import { isConnectorToolName } from "../../../core/connectors";
import type { PendingApproval } from "../../../core/operator";
import { getToolSummary } from "./tool-registry";

/** Derive a human-readable label for a tool call. Prefers `args.toolCallDescription`, falls back to `getToolSummary`. */
export function deriveActionLabel(
  toolName: string,
  args: Record<string, unknown> | undefined,
): string {
  const description = args?.toolCallDescription;
  if (typeof description === "string" && description.trim().length > 0) {
    return description.trim();
  }
  return getToolSummary(toolName, args ?? {});
}

export function deriveApprovedActionLabel(approval: PendingApproval): string {
  return deriveActionLabel(approval.toolName, approval.args);
}

/**
 * What the approval prompt shows for a call. A connector tool shows every
 * argument in full, so two writes that differ only past the first one (a
 * destination, say) never look the same.
 */
export function getApprovalSummary(approval: PendingApproval): string {
  const args = approval.args ?? {};
  if (!isConnectorToolName(approval.toolName)) {
    return getToolSummary(approval.toolName, args);
  }
  const shown = Object.entries(args)
    .filter(([name]) => name !== "toolCallDescription")
    .map(
      ([name, value]) => `${name}=${JSON.stringify(value) ?? String(value)}`,
    );
  return [approval.toolName, ...shown].join(" ");
}
