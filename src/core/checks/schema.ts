import { createHash } from "node:crypto";
import { z } from "zod";

const id = z.string().min(1);
const version = z.literal(1);
const checkId = z.string().regex(/^check:v1:[a-f0-9]{64}$/);

export const CheckAssignmentSchema = z.strictObject({
  targetId: id,
  resourceId: id,
  operationId: id,
  actorId: id,
  revision: id,
  preconditions: z.array(id),
  objectiveId: id,
});
export type CheckAssignment = z.infer<typeof CheckAssignmentSchema>;

export const CheckSchema = z.strictObject({
  version,
  checkId,
  assignment: CheckAssignmentSchema,
});
export type Check = z.infer<typeof CheckSchema>;

export function deriveCheckId(assignment: CheckAssignment): string {
  const canonical = [
    1,
    assignment.targetId,
    assignment.resourceId,
    assignment.operationId,
    assignment.actorId,
    assignment.revision,
    [...new Set(assignment.preconditions)].sort(),
    assignment.objectiveId,
  ];
  return `check:v1:${createHash("sha256").update(JSON.stringify(canonical)).digest("hex")}`;
}

export function readCheck(
  input: unknown,
): { state: "known"; check: Check } | { state: "unknown" } {
  const parsed = CheckSchema.safeParse(input);
  if (
    !parsed.success ||
    parsed.data.checkId !== deriveCheckId(parsed.data.assignment)
  ) {
    return { state: "unknown" };
  }
  return { state: "known", check: parsed.data };
}

const eventFields = { version, eventId: id, checkId };
const attemptFields = { ...eventFields, attemptId: id };
const evidenceVerdict = z.enum(["verified", "denied"]);
export const OpaqueActorRefSchema = z.string().regex(/^actor_[0-9a-f]{16}$/);
const ActorHandoffFailureSchema = z.enum([
  "identity_mismatch",
  "expired_session",
  "missing_clone",
  "reconnected",
  "isolation_unavailable",
  "probe_unavailable",
]);
export type ActorHandoffFailureKind = z.infer<typeof ActorHandoffFailureSchema>;

export const AttemptSchema = z.strictObject({
  ...attemptFields,
  kind: z.literal("attempt"),
  state: z.enum(["started", "finished"]),
});
export type Attempt = z.infer<typeof AttemptSchema>;

export const ObservationSchema = z.strictObject({
  ...attemptFields,
  kind: z.literal("observation"),
  verdict: evidenceVerdict,
});
export type Observation = z.infer<typeof ObservationSchema>;

export const DecisionSchema = z.discriminatedUnion("verdict", [
  z.strictObject({
    ...attemptFields,
    kind: z.literal("decision"),
    verdict: evidenceVerdict,
    evidenceIds: z.array(id).min(1),
  }),
  z.strictObject({
    ...attemptFields,
    kind: z.literal("decision"),
    verdict: z.literal("blocked"),
    reason: ActorHandoffFailureSchema.optional(),
    actorRef: OpaqueActorRefSchema.optional(),
  }),
  z.strictObject({
    ...attemptFields,
    kind: z.literal("decision"),
    verdict: z.literal("not-tested"),
  }),
  z.strictObject({
    ...attemptFields,
    kind: z.literal("decision"),
    verdict: z.literal("excluded"),
    policyReason: id,
  }),
]);
export type Decision = z.infer<typeof DecisionSchema>;

export const ReportStateSchema = z.strictObject({
  ...eventFields,
  kind: z.literal("report"),
  reportId: id,
  state: z.enum(["generating", "ready", "failed"]),
});
export type ReportState = z.infer<typeof ReportStateSchema>;

export const CheckEventSchema = z.union([
  AttemptSchema,
  ObservationSchema,
  DecisionSchema,
  ReportStateSchema,
]);
export type CheckEvent = z.infer<typeof CheckEventSchema>;
