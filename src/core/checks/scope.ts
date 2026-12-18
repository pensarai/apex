import { createHash } from "node:crypto";
import { z } from "zod";

const id = z.string().min(1);
const scopeId = z.string().regex(/^scope:v1:[a-f0-9]{64}$/);
const evidenceVerdict = z.enum(["verified", "denied"]);

/** Reason a change-based selection gives for a route its diff did not touch. */
export const UNCHANGED_SINCE_BASELINE = "unchanged-since-baseline";

export const ScopeOperationSchema = z.strictObject({
  operationId: id,
  applicationId: id,
  resourceId: id,
});
export type ScopeOperation = z.infer<typeof ScopeOperationSchema>;

const BaselineSchema = z.discriminatedUnion("state", [
  z.strictObject({
    state: z.literal("applied"),
    snapshotId: scopeId,
    revision: id,
    unchanged: z.array(id),
  }),
  z.strictObject({ state: z.literal("unavailable"), reason: id }),
]);
export type ScopeBaseline = z.infer<typeof BaselineSchema>;

/** The typed handoff from discovery to launch, for manual and change-based selection alike. */
export const ScopeSelectionSchema = z
  .strictObject({
    version: z.literal(1),
    source: z.enum(["manual", "change"]),
    revision: id,
    requested: z.array(ScopeOperationSchema),
    accepted: z.array(id),
    exclusions: z.array(z.strictObject({ operationId: id, reason: id })),
    baseline: BaselineSchema.nullable(),
  })
  .superRefine((selection, ctx) => {
    const requested = new Set<string>();
    for (const { operationId } of selection.requested) {
      if (requested.has(operationId))
        ctx.addIssue({
          code: "custom",
          message: `Duplicate requested operation ${operationId}`,
        });
      requested.add(operationId);
    }
    const placed = new Set<string>();
    for (const operationId of [
      ...selection.accepted,
      ...selection.exclusions.map((exclusion) => exclusion.operationId),
    ]) {
      if (!requested.has(operationId) || placed.has(operationId))
        ctx.addIssue({
          code: "custom",
          message: `Operation ${operationId} must be requested and either accepted or excluded once`,
        });
      placed.add(operationId);
    }
    if (placed.size !== requested.size)
      ctx.addIssue({
        code: "custom",
        message: "Every requested operation needs a decision",
      });
    if (selection.source === "change" && selection.baseline === null)
      ctx.addIssue({
        code: "custom",
        message: "A change-based selection must say which baseline it used",
      });
  });
export type ScopeSelection = z.infer<typeof ScopeSelectionSchema>;

const InheritedSchema = z.strictObject({
  snapshotId: scopeId,
  revision: id,
  checkId: id,
  verdict: evidenceVerdict,
});

const ScopeEntrySchema = z.strictObject({
  ...ScopeOperationSchema.shape,
  origin: z.enum(["requested", "baseline"]),
  state: z.enum(["selected", "inherited", "excluded", "removed"]),
  reason: id.nullable(),
  inherited: InheritedSchema.nullable(),
});
export type ScopeEntry = z.infer<typeof ScopeEntrySchema>;

const HandoffSchema = z.strictObject({
  source: z.enum(["manual", "change"]),
  revision: id,
  previousSnapshotId: scopeId.nullable(),
  baseline: BaselineSchema.nullable(),
  operations: z.array(ScopeEntrySchema),
});

const SettlementSchema = z.strictObject({
  operationId: id,
  revision: id,
  checkId: id,
  verdict: evidenceVerdict,
});
export type ScopeSettlement = z.infer<typeof SettlementSchema>;

export const ScopeSnapshotSchema = z.strictObject({
  version: z.literal(1),
  snapshotId: scopeId,
  handoff: HandoffSchema,
  discovered: z.array(
    z.strictObject({ ...ScopeOperationSchema.shape, source: id }),
  ),
  settled: z.array(SettlementSchema),
});
export type ScopeSnapshot = z.infer<typeof ScopeSnapshotSchema>;

export const LaunchOutcomeSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("launched"),
    snapshot: ScopeSnapshotSchema,
  }),
  z.strictObject({
    kind: z.literal("no-change"),
    revision: id,
    baselineRevision: id,
    previousSnapshotId: scopeId.nullable(),
    reason: id,
  }),
  z.strictObject({ kind: z.literal("snapshot-unavailable"), reason: id }),
  z.strictObject({
    kind: z.literal("application-unready"),
    applicationIds: z.array(id).min(1),
    reason: id,
  }),
]);
export type LaunchOutcome = z.infer<typeof LaunchOutcomeSchema>;

const byOperation = (a: { operationId: string }, b: { operationId: string }) =>
  a.operationId < b.operationId ? -1 : a.operationId > b.operationId ? 1 : 0;

function digest(handoff: z.infer<typeof HandoffSchema>): string {
  return `scope:v1:${createHash("sha256")
    .update(JSON.stringify([1, handoff]))
    .digest("hex")}`;
}

/** Parses a stored snapshot; a record whose id does not match its handoff is unknown, never empty. */
export function readScopeSnapshot(
  input: unknown,
): { state: "known"; snapshot: ScopeSnapshot } | { state: "unknown" } {
  const parsed = ScopeSnapshotSchema.safeParse(input);
  if (!parsed.success || parsed.data.snapshotId !== digest(parsed.data.handoff))
    return { state: "unknown" };
  const { handoff, discovered, settled } = parsed.data;
  const requested = new Set(
    handoff.operations
      .filter((entry) => entry.origin === "requested")
      .map((entry) => entry.operationId),
  );
  const open = new Set(
    handoff.operations
      .filter((entry) => entry.state === "selected")
      .map((entry) => entry.operationId),
  );
  for (const entry of discovered) {
    if (requested.has(entry.operationId) || open.has(entry.operationId))
      return { state: "unknown" };
    open.add(entry.operationId);
  }
  const seen = new Set<string>();
  for (const entry of settled) {
    if (
      !open.has(entry.operationId) ||
      seen.has(entry.operationId) ||
      entry.revision !== handoff.revision
    )
      return { state: "unknown" };
    seen.add(entry.operationId);
  }
  return { state: "known", snapshot: parsed.data };
}

function sameOperation(a: ScopeOperation, b: ScopeOperation): boolean {
  return (
    a.operationId === b.operationId &&
    a.applicationId === b.applicationId &&
    a.resourceId === b.resourceId
  );
}

function acceptedBaseline(
  selection: ScopeSelection,
  previous: unknown,
): { baseline: ScopeBaseline | null; previous: ScopeSnapshot | null } {
  const baseline = selection.baseline;
  if (baseline?.state !== "applied") return { baseline, previous: null };
  const record = readScopeSnapshot(previous);
  if (
    record.state === "unknown" ||
    record.snapshot.snapshotId !== baseline.snapshotId ||
    record.snapshot.handoff.revision !== baseline.revision
  )
    return {
      baseline: {
        state: "unavailable",
        reason: "baseline-provenance-rejected",
      },
      previous: null,
    };
  return { baseline, previous: record.snapshot };
}

/**
 * Reconciles a launch selection against the operations discovery lists at the
 * selection's revision. A route excluded as unchanged keeps an earlier verdict
 * only when a provenance-checked baseline vouches for it at that revision.
 */
export function reconcileScope({
  selection: input,
  catalog,
  previous = null,
}: {
  selection: ScopeSelection;
  catalog: readonly ScopeOperation[];
  previous?: unknown;
}): ScopeSnapshot {
  const selection = ScopeSelectionSchema.parse(input);
  const listed = new Map(
    catalog.map((operation) => {
      const parsed = ScopeOperationSchema.parse(operation);
      return [parsed.operationId, parsed];
    }),
  );
  const { baseline, previous: prior } = acceptedBaseline(selection, previous);
  const unchanged = new Set(
    baseline?.state === "applied" && prior
      ? prior.handoff.revision === selection.revision
        ? listed.keys()
        : baseline.unchanged
      : [],
  );
  const accepted = new Set(selection.accepted);
  const exclusions = new Map(
    selection.exclusions.map(({ operationId, reason }) => [
      operationId,
      reason,
    ]),
  );

  const inheritFrom = (operation: ScopeOperation) => {
    if (!prior || !unchanged.has(operation.operationId)) return null;
    const before = prior.handoff.operations.find(
      (entry) =>
        entry.origin === "requested" && sameOperation(entry, operation),
    );
    const settled = prior.settled.find(
      (entry) =>
        entry.operationId === operation.operationId &&
        entry.revision === prior.handoff.revision,
    );
    if (!before || !settled) return null;
    return {
      snapshotId: prior.snapshotId,
      revision: prior.handoff.revision,
      checkId: settled.checkId,
      verdict: settled.verdict,
    };
  };

  const operations: ScopeEntry[] = selection.requested.map((requested) => {
    const current = listed.get(requested.operationId);
    const entry = { ...requested, origin: "requested" as const };
    if (!current)
      return {
        ...entry,
        state: "removed",
        reason: "not-in-catalog-at-revision",
        inherited: null,
      };
    if (!sameOperation(current, requested))
      return {
        ...entry,
        ...current,
        state: accepted.has(requested.operationId) ? "selected" : "excluded",
        reason: accepted.has(requested.operationId)
          ? null
          : "catalog-changed-since-selection",
        inherited: null,
      };
    if (accepted.has(requested.operationId))
      return { ...entry, state: "selected", reason: null, inherited: null };
    const reason = exclusions.get(requested.operationId) as string;
    if (reason !== UNCHANGED_SINCE_BASELINE)
      return { ...entry, state: "excluded", reason, inherited: null };
    const inherited = inheritFrom(requested);
    return inherited
      ? { ...entry, state: "inherited", reason, inherited }
      : {
          ...entry,
          state: "excluded",
          reason: "unchanged-without-verified-baseline",
          inherited: null,
        };
  });

  const requestedIds = new Set(operations.map((entry) => entry.operationId));
  const requestedApps = new Set(
    selection.requested.map((operation) => operation.applicationId),
  );
  for (const entry of prior?.handoff.operations ?? []) {
    if (
      entry.origin !== "requested" ||
      !requestedApps.has(entry.applicationId) ||
      entry.state === "removed" ||
      requestedIds.has(entry.operationId) ||
      listed.has(entry.operationId)
    )
      continue;
    operations.push({
      operationId: entry.operationId,
      applicationId: entry.applicationId,
      resourceId: entry.resourceId,
      origin: "baseline",
      state: "removed",
      reason: "not-in-catalog-at-revision",
      inherited: null,
    });
  }

  const handoff = {
    source: selection.source,
    revision: selection.revision,
    previousSnapshotId: prior?.snapshotId ?? null,
    baseline,
    operations: operations.sort(byOperation),
  };
  return {
    version: 1,
    snapshotId: digest(handoff),
    handoff,
    discovered: [],
    settled: [],
  };
}

function requireSnapshot(snapshot: ScopeSnapshot): ScopeSnapshot {
  const record = readScopeSnapshot(snapshot);
  if (record.state === "unknown") throw new Error("Invalid scope snapshot");
  return record.snapshot;
}

/** Adds an operation found during the run as outstanding work; the requested handoff is never rewritten. */
export function discoverOperation(
  snapshot: ScopeSnapshot,
  operation: ScopeOperation,
  source: string,
): ScopeSnapshot {
  const current = requireSnapshot(snapshot);
  const parsed = ScopeOperationSchema.parse(operation);
  const known =
    current.handoff.operations.some(
      (entry) =>
        entry.origin === "requested" &&
        entry.operationId === parsed.operationId,
    ) ||
    current.discovered.some(
      (entry) => entry.operationId === parsed.operationId,
    );
  if (known) return current;
  return {
    ...current,
    discovered: [
      ...current.discovered,
      { ...parsed, source: id.parse(source) },
    ].sort(byOperation),
  };
}

/** Records the verdict that settled an in-scope operation at this snapshot's revision. */
export function settleScopeOperation(
  snapshot: ScopeSnapshot,
  settlement: Omit<ScopeSettlement, "revision">,
): ScopeSnapshot {
  const current = requireSnapshot(snapshot);
  const inScope =
    current.handoff.operations.some(
      (entry) =>
        entry.operationId === settlement.operationId &&
        entry.state === "selected",
    ) ||
    current.discovered.some(
      (entry) => entry.operationId === settlement.operationId,
    );
  if (!inScope)
    throw new Error(
      `Operation ${settlement.operationId} is not open work in this snapshot`,
    );
  const record = SettlementSchema.parse({
    ...settlement,
    revision: current.handoff.revision,
  });
  const existing = current.settled.find(
    (entry) => entry.operationId === record.operationId,
  );
  if (existing) {
    if (
      existing.checkId === record.checkId &&
      existing.verdict === record.verdict
    )
      return current;
    throw new Error(`Operation ${record.operationId} is already settled`);
  }
  return {
    ...current,
    settled: [...current.settled, record].sort(byOperation),
  };
}

/** Separate denominators: a narrower launch never reads as a more complete one. */
export function summarizeScope(snapshot: ScopeSnapshot) {
  const current = requireSnapshot(snapshot);
  const requested = current.handoff.operations.filter(
    (entry) => entry.origin === "requested",
  );
  const settled = new Set(current.settled.map((entry) => entry.operationId));
  const ids = (entries: readonly { operationId: string }[]) =>
    entries.map((entry) => entry.operationId);
  const inState = (state: ScopeEntry["state"]) =>
    current.handoff.operations.filter((entry) => entry.state === state);
  const open = [
    ...inState("selected").filter((entry) => !settled.has(entry.operationId)),
    ...current.discovered.filter((entry) => !settled.has(entry.operationId)),
  ].sort(byOperation);
  return {
    snapshotId: current.snapshotId,
    revision: current.handoff.revision,
    source: current.handoff.source,
    baseline: current.handoff.baseline?.state ?? "none",
    requested: ids(requested),
    selected: ids(inState("selected")),
    inherited: ids(inState("inherited")),
    excluded: ids(inState("excluded")),
    removed: ids(inState("removed")),
    discovered: ids(current.discovered),
    settled: [...settled].sort(),
    outstanding: ids(open),
  };
}

/**
 * A no-change decision needs a baseline revision to compare against. Without
 * one the comparison never happened, which is an unavailable snapshot.
 */
export function noChangeOutcome({
  revision,
  baselineRevision,
  previous = null,
  reason,
}: {
  revision: string;
  baselineRevision: string | null | undefined;
  previous?: unknown;
  reason: string;
}): LaunchOutcome {
  if (!baselineRevision)
    return {
      kind: "snapshot-unavailable",
      reason: "no-change-without-baseline",
    };
  const record = previous === null ? null : readScopeSnapshot(previous);
  return LaunchOutcomeSchema.parse({
    kind: "no-change",
    revision,
    baselineRevision,
    previousSnapshotId:
      record?.state === "known" &&
      record.snapshot.handoff.revision === baselineRevision
        ? record.snapshot.snapshotId
        : null,
    reason,
  });
}
