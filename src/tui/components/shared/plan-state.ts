import { AgentEventBus } from "../../../core/eventBus";
import {
  createPlanProjection,
  type PlanSnapshot,
  planSnapshotSchema,
} from "../../../core/harness/plan";
import type { DisplayMessage } from "../agent-display";

export function latestPlanSnapshot(
  messages: readonly DisplayMessage[],
  seed: PlanSnapshot | null = null,
): PlanSnapshot | null {
  let snapshot = seed;
  for (const message of messages) {
    if (
      message.role !== "tool" ||
      message.toolName !== "update_plan" ||
      message.status !== "completed" ||
      (seed !== null && message.fromModelHistory)
    )
      continue;
    const result = message.result;
    if (
      typeof result === "object" &&
      result !== null &&
      (("success" in result && result.success === false) ||
        ("blocked" in result && result.blocked === true) ||
        ("type" in result &&
          (result.type === "error-text" || result.type === "error-json")))
    )
      continue;
    const parsed = planSnapshotSchema.parse(result);
    if (parsed.revision === 0)
      throw new Error("An accepted plan update must have a positive revision");
    if (!snapshot || parsed.revision > snapshot.revision) snapshot = parsed;
    else if (
      parsed.revision === snapshot.revision &&
      JSON.stringify(parsed) !== JSON.stringify(snapshot)
    )
      throw new Error("Conflicting recorded plan revision");
  }
  return snapshot;
}

export function recordedPlanSnapshot(
  events: NonNullable<Parameters<typeof createPlanProjection>[2]>,
  sessionId: string,
): PlanSnapshot {
  const projection = createPlanProjection(
    new AgentEventBus(),
    sessionId,
    events,
  );
  try {
    return projection.read();
  } finally {
    projection.dispose();
  }
}
