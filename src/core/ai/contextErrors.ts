import type { FitContextResult } from "./contextManagement";

/** History must be summarized before the next provider call. */
export class InStreamCompactionRequired extends Error {
  constructor(readonly fitted: FitContextResult) {
    super("In-stream compaction required before provider dispatch");
  }
}

export class CompactionRejectedError extends Error {}

/** The object path's overflow, after the provider's error was classified. */
export class ContextLengthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContextLengthError";
  }
}

/**
 * Terminal: all recovery paths exhausted. The only context-length error
 * allowed to escape `streamResponse` — others are recoverable by design.
 */
export class ContextLengthExhaustedError extends Error {
  readonly restartDepth: number;
  constructor(message: string, restartDepth: number) {
    super(message);
    this.name = "ContextLengthExhaustedError";
    this.restartDepth = restartDepth;
  }
}

/** Approved calls cannot be summarized away, so an oversized replay is terminal. */
export class PendingApprovalExceedsContextError extends ContextLengthExhaustedError {
  constructor(restartDepth: number) {
    super(
      "Pending tool approvals do not fit in the model's context window",
      restartDepth,
    );
    this.name = "PendingApprovalExceedsContextError";
  }
}

/** The latest user message is never paraphrased, so one the window cannot hold is terminal. */
export class LatestUserMessageExceedsContextError extends ContextLengthExhaustedError {
  constructor(restartDepth: number) {
    super(
      "The latest user message does not fit in the model's context window",
      restartDepth,
    );
    this.name = "LatestUserMessageExceedsContextError";
  }
}
