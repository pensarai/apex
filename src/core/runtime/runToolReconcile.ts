import type { RecordedToolOperation } from "./runToolStore";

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

export class UnsettledToolOperationError extends Error {
  constructor(op: RecordedToolOperation) {
    super(unsettledToolOperationReason(op));
    this.name = "UnsettledToolOperationError";
  }
}
