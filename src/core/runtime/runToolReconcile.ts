import { createHash } from "node:crypto";
import type { ToolResultPart } from "ai";
import type { RecordedToolOperation } from "./runToolStore";

/** Recoveries that may each discard one interrupted read before it pauses. */
export const TOOL_READ_RETRY_BUDGET = 2;

/** Durable proof, issued by whatever committed the effect, that an operation's effect happened. */
export interface ToolEffectReceipt {
  operationId: string;
  toolCallId: string;
  inputDigest: string;
  output: ToolResultPart["output"];
}

/** Host lookup consulted before an interrupted effectful operation is repeated. */
export interface ToolEffectReceipts {
  lookup(runId: string, operationId: string): Promise<ToolEffectReceipt | null>;
}

export type ToolReconciliation =
  | { decision: "reuse"; output: ToolResultPart["output"] }
  | { decision: "committed"; output: ToolResultPart["output"] }
  | { decision: "repeat" }
  | { decision: "pause"; reason: string };

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map(
        (key) =>
          `${JSON.stringify(key)}:${canonicalJson((value as Record<string, unknown>)[key])}`,
      )
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

export function toolInputDigest(toolName: string, input: unknown): string {
  return createHash("sha256")
    .update(canonicalJson({ toolName, input }))
    .digest("hex");
}

const pauseReasons = {
  read_only: "the journal has no settled result and does not authorize a retry",
  external_effect:
    "the journal cannot establish whether an external effect occurred",
  local_mutation:
    "the journal cannot establish whether a local mutation occurred",
  shell_state: "the journal cannot restore shell or in-memory state",
} as const satisfies Record<RecordedToolOperation["policy"], string>;

export function unsettledToolOperationReason(
  op: RecordedToolOperation,
): string {
  return `tool operation ${op.toolCallId} (${op.toolName}) is ${op.state}; ${pauseReasons[op.policy]}`;
}

function receiptMatches(
  op: RecordedToolOperation,
  receipt: ToolEffectReceipt,
): boolean {
  return (
    receipt.operationId === op.operationId &&
    receipt.toolCallId === op.toolCallId &&
    receipt.inputDigest === toolInputDigest(op.toolName, op.input)
  );
}

/**
 * Settles what an interrupted operation may do next: reuse its journaled
 * result, adopt a matching host receipt, repeat a harmless read within its
 * budget, or pause with a reason. Never guesses that an effect did not happen.
 */
export function reconcileToolOperation(
  op: RecordedToolOperation,
  options: {
    receipt?: ToolEffectReceipt | null;
    priorRepeats?: number;
    retryBudget?: number;
  } = {},
): ToolReconciliation {
  if (op.state === "settled" && op.output !== undefined) {
    return { decision: "reuse", output: op.output };
  }
  const { receipt } = options;
  if (receipt && op.policy !== "shell_state") {
    if (receiptMatches(op, receipt)) {
      return { decision: "committed", output: receipt.output };
    }
    return {
      decision: "pause",
      reason: `${unsettledToolOperationReason(op)}; the host receipt belongs to a different operation or input`,
    };
  }
  if (op.policy === "read_only") {
    const budget = options.retryBudget ?? TOOL_READ_RETRY_BUDGET;
    if ((options.priorRepeats ?? 0) < budget) return { decision: "repeat" };
    return {
      decision: "pause",
      reason: `tool operation ${op.toolCallId} (${op.toolName}) is ${op.state}; its read retry budget (${budget}) is exhausted`,
    };
  }
  return { decision: "pause", reason: unsettledToolOperationReason(op) };
}

export class UnsettledToolOperationError extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "UnsettledToolOperationError";
  }
}
