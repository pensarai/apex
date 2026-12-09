import { isConnectorToolName } from "../../../core/connectors";
import { isSensitiveHeaderName } from "../../../core/http/types";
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

const APPROVAL_VALUE_CHARS = 80;

/**
 * What the approval prompt shows for a call. A connector tool shows every
 * argument, so two writes that differ only past the first one (a destination,
 * say) never look the same; values under a secret-looking name are hidden and
 * long values are cut.
 */
export function getApprovalSummary(approval: PendingApproval): string {
  const args = approval.args ?? {};
  if (!isConnectorToolName(approval.toolName)) {
    return getToolSummary(approval.toolName, args);
  }
  const shown = Object.entries(args)
    .filter(([name]) => name !== "toolCallDescription")
    .map(([name, value]) => `${name}=${approvalValue(name, value)}`);
  return [approval.toolName, ...shown].join(" ");
}

function approvalValue(name: string, value: unknown): string {
  const text = isSensitiveHeaderName(name)
    ? "[redacted]"
    : typeof value === "string"
      ? JSON.stringify(value)
      : (JSON.stringify(value, (key, inner) =>
          key && isSensitiveHeaderName(key) ? "[redacted]" : inner,
        ) ?? String(value));
  return text.length > APPROVAL_VALUE_CHARS
    ? `${text.slice(0, APPROVAL_VALUE_CHARS - 1)}…`
    : text;
}
