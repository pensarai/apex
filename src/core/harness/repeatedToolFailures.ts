import type { StepResult, StopCondition, ToolSet } from "ai";

/** Identical failed tool calls in a row that end a run when its config sets no limit. */
export const DEFAULT_REPEATED_TOOL_FAILURES = 10;

export interface RepeatedToolFailure {
  toolName: string;
  error: string;
  count: number;
}

type ContentPart = StepResult<ToolSet>["content"][number];

function failureOf(part: ContentPart): string | undefined {
  if (part.type === "tool-error") {
    return part.error instanceof Error
      ? part.error.message
      : String(part.error);
  }
  if (part.type !== "tool-result") return undefined;
  const output = part.output as { success?: unknown; error?: unknown } | null;
  return typeof output === "object" &&
    output !== null &&
    output.success === false &&
    typeof output.error === "string" &&
    output.error !== ""
    ? output.error
    : undefined;
}

/** The newest run of consecutive tool calls that failed with the same tool and error. */
export function trailingToolFailure(
  steps: StepResult<ToolSet>[],
): RepeatedToolFailure | undefined {
  let streak: RepeatedToolFailure | undefined;
  for (let s = steps.length - 1; s >= 0; s--) {
    const content = steps[s]?.content ?? [];
    for (let p = content.length - 1; p >= 0; p--) {
      const part = content[p];
      if (!part || (part.type !== "tool-result" && part.type !== "tool-error"))
        continue;
      const error = failureOf(part);
      if (error === undefined) return streak;
      if (!streak) streak = { toolName: part.toolName, error, count: 0 };
      if (streak.toolName !== part.toolName || streak.error !== error)
        return streak;
      streak.count++;
    }
  }
  return streak;
}

/** Stops a run whose last `limit` tool calls all failed the same way, the model retrying a call that cannot succeed. */
export function repeatedToolFailures(
  limit: number,
  onStop: (failure: RepeatedToolFailure) => void,
): StopCondition<ToolSet> {
  return ({ steps }) => {
    const failure = trailingToolFailure(steps);
    if (!failure || failure.count < limit) return false;
    onStop(failure);
    return true;
  };
}

export class RepeatedToolFailureError extends Error {
  override name = "RepeatedToolFailureError";
  constructor(readonly failure: RepeatedToolFailure) {
    super(
      `Stopped after ${failure.count} consecutive ${failure.toolName} calls failed with: ${failure.error}`,
    );
  }
}
