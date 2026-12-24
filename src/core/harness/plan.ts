import { z } from "zod";
import type { AgentEventBus, AgentEventMap } from "../eventBus";
import { type RecordedEvent, replayThenSubscribe } from "./recordedEvents";

const planItemsSchema = z.array(
  z
    .object({
      step: z.string().trim().min(1),
      status: z.enum(["pending", "in_progress", "completed"]),
    })
    .strict(),
);

export const planUpdateInputSchema = z
  .object({
    plan: planItemsSchema,
    explanation: z.string().optional(),
  })
  .strict()
  .refine(
    (value) =>
      new TextEncoder().encode(JSON.stringify(value)).length <= 16 * 1024,
    "The serialized plan must not exceed 16 KiB",
  );

export const planSnapshotSchema = z
  .object({
    version: z.literal(1),
    revision: z.number().int().nonnegative(),
    plan: planItemsSchema,
    explanation: z.string().optional(),
  })
  .strict();

export type PlanSnapshot = z.infer<typeof planSnapshotSchema>;

export interface PlanProjection {
  read(): PlanSnapshot;
  prepare(
    input: z.infer<typeof planUpdateInputSchema>,
    toolCallId: string,
  ): PlanSnapshot;
  accept(event: AgentEventMap["tool-result"]): void;
  dispose(): void;
}

export function createPlanProjection(
  bus: AgentEventBus,
  sessionId: string,
  recorded: readonly RecordedEvent[] = [],
): PlanProjection {
  let snapshot: PlanSnapshot = { version: 1, revision: 0, plan: [] };
  let revision = 0;
  const accepted = new Map<string, PlanSnapshot>();
  const prepared = new Map<string, PlanSnapshot>();
  const revisions = new Map<number, PlanSnapshot>();
  const belongs = (event: { sessionId?: string; subagentId?: string }) =>
    (event.sessionId ?? event.subagentId ?? sessionId) === sessionId;
  const accept = (event: AgentEventMap["tool-result"]) => {
    if (event.toolName !== "update_plan" || !belongs(event)) return;
    const result = event.result;
    if (
      typeof result === "object" &&
      result !== null &&
      (("success" in result && result.success === false) ||
        ("blocked" in result && result.blocked === true) ||
        ("type" in result &&
          (result.type === "error-text" || result.type === "error-json")))
    )
      return;
    const parsed = planSnapshotSchema.parse(result);
    if (parsed.revision === 0)
      throw new Error("An accepted plan update must have a positive revision");
    const previous = accepted.get(event.toolCallId);
    if (previous) {
      if (JSON.stringify(previous) !== JSON.stringify(parsed))
        throw new Error("Conflicting recorded plan result");
      return;
    }
    const sameRevision = revisions.get(parsed.revision);
    if (sameRevision && JSON.stringify(parsed) !== JSON.stringify(sameRevision))
      throw new Error("Conflicting recorded plan revision");
    accepted.set(event.toolCallId, parsed);
    revisions.set(parsed.revision, parsed);
    revision = Math.max(revision, parsed.revision);
    if (parsed.revision > snapshot.revision) snapshot = parsed;
  };
  const pending = new Set<string>();
  const settled = new Set<string>();
  for (const record of recorded) {
    if (
      !belongs(record.payload) ||
      record.event === "message-delivered" ||
      record.payload.toolName !== "update_plan"
    )
      continue;
    if (record.event === "tool-call-complete")
      pending.add(record.payload.toolCallId);
    else settled.add(record.payload.toolCallId);
  }
  for (const id of settled) pending.delete(id);
  if (pending.size)
    throw new Error(
      "Recorded plan update has an unknown outcome; recovery requires its completion",
    );
  const dispose = replayThenSubscribe(bus, { "tool-result": accept }, recorded);
  return {
    read: () => structuredClone(snapshot),
    prepare(input, toolCallId) {
      const prior = prepared.get(toolCallId) ?? accepted.get(toolCallId);
      if (prior) return structuredClone(prior);
      const value: PlanSnapshot = {
        version: 1,
        revision: ++revision,
        ...planUpdateInputSchema.parse(input),
      };
      prepared.set(toolCallId, value);
      return structuredClone(value);
    },
    accept,
    dispose,
  };
}
