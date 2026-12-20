import { createHash } from "node:crypto";
import { mkdir, open, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import { reduceTaskJournal } from "./reducer";
import type {
  AdmitScopeCommand,
  AnswerOrReferReviewCommand,
  CloseOrWithdrawReviewCommand,
  JournalAvailability,
  JournalChangesPage,
  JournalUnavailable,
  JournalWriteResult,
  OpenReviewCommand,
  RecordAssignmentCommand,
  RecordOutcomeCommand,
  TaskJournalStore,
} from "./store";
import {
  JOURNAL_SCHEMA_VERSION,
  type JournalEntry,
  JournalEntrySchema,
  type JournalParticipant,
  type ReducedScopeRevision,
  type ReducedTaskJournal,
} from "./types";
import {
  buildJournalSummaryView,
  type JournalCloseoutCheck,
  type JournalObjectiveDetailView,
  type JournalPendingNotice,
  type JournalSummaryView,
} from "./views";

type SqlValue = string | number | null;
interface Database {
  exec(sql: string): void;
  prepare(sql: string): {
    get(...values: SqlValue[]): unknown;
    all(...values: SqlValue[]): unknown[];
    run(...values: SqlValue[]): unknown;
  };
  close(): void;
}

const APPLICATION_ID = 0x41504a4e;
const STORE_VERSION = 1;

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS journal_runs (
  run_id TEXT PRIMARY KEY,
  head_sequence INTEGER NOT NULL,
  active_scope_revision TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS journal_entries (
  run_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  event_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  scope_revision TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  entry_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (run_id, sequence),
  UNIQUE (run_id, event_id),
  FOREIGN KEY (run_id) REFERENCES journal_runs(run_id)
);

CREATE INDEX IF NOT EXISTS idx_journal_entries_run_seq
  ON journal_entries (run_id, sequence);

CREATE TABLE IF NOT EXISTS journal_assignments (
  run_id TEXT NOT NULL,
  assignment_id TEXT NOT NULL,
  scope_revision TEXT NOT NULL,
  objective_id TEXT NOT NULL,
  worker_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  entity_revision INTEGER NOT NULL,
  status TEXT NOT NULL,
  PRIMARY KEY (run_id, assignment_id),
  FOREIGN KEY (run_id) REFERENCES journal_runs(run_id)
);

CREATE TABLE IF NOT EXISTS journal_reviews (
  run_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  scope_revision TEXT NOT NULL,
  status TEXT NOT NULL,
  request_revision INTEGER NOT NULL,
  owner_kind TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  opened_by_kind TEXT NOT NULL,
  opened_by_id TEXT NOT NULL,
  affected_objectives_json TEXT NOT NULL,
  PRIMARY KEY (run_id, request_id),
  FOREIGN KEY (run_id) REFERENCES journal_runs(run_id)
);

CREATE TABLE IF NOT EXISTS journal_pending_notices (
  run_id TEXT NOT NULL,
  recipient_kind TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  latest_sequence INTEGER NOT NULL,
  acknowledged_sequence INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (run_id, recipient_kind, recipient_id),
  FOREIGN KEY (run_id) REFERENCES journal_runs(run_id)
);
`;

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

function hashPayload(value: unknown): string {
  return createHash("sha256")
    .update(JSON.stringify(sortKeys(value)))
    .digest("hex");
}

function readTransaction<T>(db: Database, operation: () => T): T {
  db.exec("BEGIN");
  try {
    const value = operation();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    try {
      db.exec("ROLLBACK");
    } catch (rollbackError) {
      throw new AggregateError(
        [error, rollbackError],
        "Journal read transaction failed",
      );
    }
    throw error;
  }
}

function writeTransaction<T>(db: Database, operation: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const value = operation();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    try {
      db.exec("ROLLBACK");
    } catch (rollbackError) {
      throw new AggregateError(
        [error, rollbackError],
        "Journal write transaction failed",
      );
    }
    throw error;
  }
}

function participantEquals(
  a: JournalParticipant,
  b: JournalParticipant,
): boolean {
  return a.kind === b.kind && a.id === b.id;
}

function scopeJournalForCaller(
  journal: ReducedTaskJournal,
  caller: JournalParticipant,
): ReducedTaskJournal {
  if (caller.kind !== "worker") return journal;

  const revisions: Record<string, ReducedScopeRevision> = {};
  for (const [rev, scope] of Object.entries(journal.revisions)) {
    const objectives = scope.objectives.filter((obj) =>
      obj.assignments.some((a) => a.workerId === caller.id),
    );
    const allowedObjectiveIds = new Set(objectives.map((o) => o.objectiveId));
    const reviews = scope.reviews.filter(
      (review) =>
        participantEquals(review.decisionOwner, caller) ||
        participantEquals(review.openedBy, caller) ||
        review.affectedObjectiveIds.some((id) => allowedObjectiveIds.has(id)),
    );
    revisions[rev] = {
      ...scope,
      objectives,
      reviews,
      unmatchedLegacyUnits: [],
    };
  }
  return {
    ...journal,
    revisions,
  };
}

function filterEntriesForCaller(
  entries: JournalEntry[],
  caller: JournalParticipant,
): JournalEntry[] {
  if (caller.kind !== "worker") return entries;
  const workerObjectiveIds = new Set<string>();
  const workerUnitIds = new Set<string>();
  for (const entry of entries) {
    if (entry.kind === "assignment-recorded" && entry.workerId === caller.id) {
      workerObjectiveIds.add(entry.objectiveId);
      for (const unitId of entry.unitIds) workerUnitIds.add(unitId);
    }
  }
  return entries.filter((entry) => {
    switch (entry.kind) {
      case "scope-admitted":
        return false;
      case "assignment-recorded":
        return entry.workerId === caller.id;
      case "outcome-recorded":
        return (
          workerUnitIds.has(entry.unitId) ||
          (entry.objectiveId !== undefined &&
            workerObjectiveIds.has(entry.objectiveId))
        );
      case "review-opened":
        return (
          participantEquals(entry.decisionOwner, caller) ||
          participantEquals(entry.source, caller) ||
          entry.affectedObjectiveIds.some((id) => workerObjectiveIds.has(id))
        );
      case "review-answered":
        return (
          participantEquals(entry.nextOwner, caller) ||
          participantEquals(entry.source, caller)
        );
      case "review-closed":
        return false;
      default:
        return false;
    }
  });
}

export async function openSqliteTaskJournalStore(
  filename: string,
): Promise<TaskJournalStore> {
  const moduleName = typeof Bun !== "undefined" ? "bun:sqlite" : "node:sqlite";
  let sqlite: {
    Database?: new (filename: string) => Database;
    DatabaseSync?: new (filename: string) => Database;
  };
  try {
    sqlite = createRequire(import.meta.url)(moduleName);
  } catch (cause) {
    throw new Error("SQLite task journal requires Bun or Node 22.13+", {
      cause,
    });
  }
  const Constructor = sqlite.Database ?? sqlite.DatabaseSync;
  if (!Constructor) throw new Error("SQLite runtime is unavailable");

  const resolved = path.resolve(filename);
  await mkdir(path.dirname(resolved), { recursive: true, mode: 0o700 });
  const file = await open(resolved, "a", 0o600);
  await file.close();
  const canonicalPath = await realpath(resolved);
  const db = new Constructor(canonicalPath);
  let closed = false;

  try {
    db.exec("PRAGMA busy_timeout = 5000");
    db.exec("PRAGMA foreign_keys = ON");
    db.exec("PRAGMA journal_mode = WAL");
    writeTransaction(db, () => {
      const app = db.prepare("PRAGMA application_id").get() as {
        application_id: number;
      };
      const ver = db.prepare("PRAGMA user_version").get() as {
        user_version: number;
      };
      if (app.application_id === 0 && ver.user_version === 0) {
        db.exec(SCHEMA_SQL);
        db.exec(`PRAGMA application_id = ${APPLICATION_ID}`);
        db.exec(`PRAGMA user_version = ${STORE_VERSION}`);
      } else if (
        app.application_id !== APPLICATION_ID ||
        ver.user_version !== STORE_VERSION
      ) {
        throw new Error("Unsupported task journal database schema");
      } else {
        db.exec(SCHEMA_SQL);
      }
    });
  } catch (error) {
    db.close();
    throw error;
  }

  function ensureOpen() {
    if (closed) throw new Error("Task journal store is closed");
  }

  function checkIdempotency(
    runId: string,
    eventId: string,
    digest: string,
  ): JournalWriteResult | null {
    const existing = db
      .prepare(
        "SELECT sequence, payload_digest, entry_json FROM journal_entries WHERE run_id = ? AND event_id = ?",
      )
      .get(runId, eventId) as
      | { sequence: number; payload_digest: string; entry_json: string }
      | undefined;
    if (!existing) return null;
    if (existing.payload_digest !== digest) {
      return {
        ok: false,
        code: "source-event-conflict",
        message: `Event ${eventId} already committed with different content`,
      };
    }
    const entry = JournalEntrySchema.parse(JSON.parse(existing.entry_json));
    return {
      ok: true,
      sequence: existing.sequence,
      deduplicated: true,
      entry,
    };
  }

  function nextSequence(
    runId: string,
    timestamp: string,
    activeScopeRevision?: string,
  ): number {
    const row = db
      .prepare("SELECT head_sequence FROM journal_runs WHERE run_id = ?")
      .get(runId) as { head_sequence: number } | undefined;
    if (!row) {
      db.prepare(
        "INSERT INTO journal_runs (run_id, head_sequence, active_scope_revision, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
      ).run(runId, 1, activeScopeRevision ?? null, timestamp, timestamp);
      return 1;
    }
    const seq = row.head_sequence + 1;
    if (activeScopeRevision !== undefined) {
      db.prepare(
        "UPDATE journal_runs SET head_sequence = ?, active_scope_revision = ?, updated_at = ? WHERE run_id = ?",
      ).run(seq, activeScopeRevision, timestamp, runId);
    } else {
      db.prepare(
        "UPDATE journal_runs SET head_sequence = ?, updated_at = ? WHERE run_id = ?",
      ).run(seq, timestamp, runId);
    }
    return seq;
  }

  function insertEntry(entry: JournalEntry, digest: string) {
    db.prepare(
      "INSERT INTO journal_entries (run_id, sequence, event_id, kind, scope_revision, payload_digest, entry_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    ).run(
      entry.runId,
      entry.sequence,
      entry.eventId,
      entry.kind,
      entry.scopeRevision,
      digest,
      JSON.stringify(entry),
      entry.timestamp,
    );
  }

  function requireScopeAdmitted(runId: string, scopeRevision: string): boolean {
    const row = db
      .prepare(
        "SELECT 1 FROM journal_entries WHERE run_id = ? AND kind = 'scope-admitted' AND scope_revision = ? LIMIT 1",
      )
      .get(runId, scopeRevision);
    return row !== undefined;
  }

  function upsertPendingNotice(
    runId: string,
    recipient: JournalParticipant,
    sequence: number,
    timestamp: string,
  ) {
    db.prepare(
      `INSERT INTO journal_pending_notices (run_id, recipient_kind, recipient_id, latest_sequence, acknowledged_sequence, updated_at)
       VALUES (?, ?, ?, ?, 0, ?)
       ON CONFLICT (run_id, recipient_kind, recipient_id)
       DO UPDATE SET latest_sequence = MAX(latest_sequence, excluded.latest_sequence), updated_at = excluded.updated_at`,
    ).run(runId, recipient.kind, recipient.id, sequence, timestamp);
  }

  function loadReducedRun(
    runId: string,
    caller: JournalParticipant,
  ): JournalAvailability {
    const run = db
      .prepare(
        "SELECT active_scope_revision FROM journal_runs WHERE run_id = ?",
      )
      .get(runId) as { active_scope_revision: string | null } | undefined;
    if (!run) {
      return {
        available: false,
        state: "journal-unavailable",
        runId,
        reason: "No task journal was recorded for this run",
      };
    }
    const rows = db
      .prepare(
        "SELECT entry_json FROM journal_entries WHERE run_id = ? ORDER BY sequence ASC",
      )
      .all(runId) as Array<{ entry_json: string }>;
    const entries = rows.map((row) =>
      JournalEntrySchema.parse(JSON.parse(row.entry_json)),
    );
    const reduced = reduceTaskJournal(entries, {
      ...(run.active_scope_revision
        ? { activeScopeRevision: run.active_scope_revision }
        : {}),
    });
    return {
      available: true,
      state: "available",
      runId,
      journal: scopeJournalForCaller(reduced, caller),
    };
  }

  return {
    async admitScope(cmd: AdmitScopeCommand): Promise<JournalWriteResult> {
      ensureOpen();
      if (cmd.caller.kind !== "host") {
        return {
          ok: false,
          code: "unauthorized",
          message: "Only the host may admit scope",
        };
      }
      const timestamp = cmd.timestamp ?? new Date().toISOString();
      const digest = hashPayload({
        kind: "scope-admitted",
        runId: cmd.runId,
        scopeRevision: cmd.scopeRevision,
        source: cmd.caller,
        objectives: cmd.objectives,
        supersedesRevision: cmd.supersedesRevision ?? null,
      });

      return writeTransaction(db, () => {
        const dup = checkIdempotency(cmd.runId, cmd.eventId, digest);
        if (dup) return dup;
        const sequence = nextSequence(cmd.runId, timestamp, cmd.scopeRevision);
        const entry = JournalEntrySchema.parse({
          schemaVersion: JOURNAL_SCHEMA_VERSION,
          runId: cmd.runId,
          sequence,
          eventId: cmd.eventId,
          source: cmd.caller,
          scopeRevision: cmd.scopeRevision,
          timestamp,
          kind: "scope-admitted",
          objectives: cmd.objectives,
          supersedesRevision: cmd.supersedesRevision ?? null,
        });
        insertEntry(entry, digest);
        return { ok: true, sequence, deduplicated: false, entry };
      });
    },

    async recordAssignment(
      cmd: RecordAssignmentCommand,
    ): Promise<JournalWriteResult> {
      ensureOpen();
      if (cmd.caller.kind !== "host") {
        return {
          ok: false,
          code: "unauthorized",
          message: "Only the host may record assignments",
        };
      }
      const timestamp = cmd.timestamp ?? new Date().toISOString();
      const digest = hashPayload({
        kind: "assignment-recorded",
        runId: cmd.runId,
        scopeRevision: cmd.scopeRevision,
        source: cmd.caller,
        assignmentId: cmd.assignmentId,
        objectiveId: cmd.objectiveId,
        unitIds: cmd.unitIds,
        workerId: cmd.workerId,
        workerSessionId: cmd.workerSessionId,
        attemptId: cmd.attemptId,
        generation: cmd.generation,
        expectedEntityRevision: cmd.expectedEntityRevision,
        status: cmd.status,
        untestedReason: cmd.untestedReason ?? null,
      });

      return writeTransaction(db, () => {
        const dup = checkIdempotency(cmd.runId, cmd.eventId, digest);
        if (dup) return dup;
        if (!requireScopeAdmitted(cmd.runId, cmd.scopeRevision)) {
          return {
            ok: false,
            code: "not-found",
            message: `Scope revision "${cmd.scopeRevision}" has not been admitted`,
          };
        }
        const current = db
          .prepare(
            "SELECT worker_id, generation, entity_revision FROM journal_assignments WHERE run_id = ? AND assignment_id = ?",
          )
          .get(cmd.runId, cmd.assignmentId) as
          | { worker_id: string; generation: number; entity_revision: number }
          | undefined;

        const currentRev = current?.entity_revision ?? 0;
        if (cmd.expectedEntityRevision !== currentRev) {
          return {
            ok: false,
            code: "revision-conflict",
            message: `Assignment ${cmd.assignmentId} expected revision ${cmd.expectedEntityRevision}, actual ${currentRev}`,
            currentRevision: currentRev,
            ...(current
              ? {
                  currentOwner: {
                    kind: "worker" as const,
                    id: current.worker_id,
                  },
                }
              : {}),
          };
        }
        if (current && cmd.generation < current.generation) {
          return {
            ok: false,
            code: "revision-conflict",
            message: `Assignment ${cmd.assignmentId} stale generation ${cmd.generation} < ${current.generation}`,
            currentRevision: currentRev,
            currentOwner: { kind: "worker", id: current.worker_id },
          };
        }

        const nextRev = currentRev + 1;
        const sequence = nextSequence(cmd.runId, timestamp);
        const entry = JournalEntrySchema.parse({
          schemaVersion: JOURNAL_SCHEMA_VERSION,
          runId: cmd.runId,
          sequence,
          eventId: cmd.eventId,
          source: cmd.caller,
          scopeRevision: cmd.scopeRevision,
          timestamp,
          kind: "assignment-recorded",
          assignmentId: cmd.assignmentId,
          objectiveId: cmd.objectiveId,
          unitIds: cmd.unitIds,
          workerId: cmd.workerId,
          ...(cmd.workerSessionId
            ? { workerSessionId: cmd.workerSessionId }
            : {}),
          attemptId: cmd.attemptId,
          generation: cmd.generation,
          entityRevision: nextRev,
          status: cmd.status,
          untestedReason: cmd.untestedReason ?? null,
        });
        insertEntry(entry, digest);

        if (current) {
          db.prepare(
            "UPDATE journal_assignments SET scope_revision = ?, objective_id = ?, worker_id = ?, attempt_id = ?, generation = ?, entity_revision = ?, status = ? WHERE run_id = ? AND assignment_id = ?",
          ).run(
            cmd.scopeRevision,
            cmd.objectiveId,
            cmd.workerId,
            cmd.attemptId,
            cmd.generation,
            nextRev,
            cmd.status,
            cmd.runId,
            cmd.assignmentId,
          );
        } else {
          db.prepare(
            "INSERT INTO journal_assignments (run_id, assignment_id, scope_revision, objective_id, worker_id, attempt_id, generation, entity_revision, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          ).run(
            cmd.runId,
            cmd.assignmentId,
            cmd.scopeRevision,
            cmd.objectiveId,
            cmd.workerId,
            cmd.attemptId,
            cmd.generation,
            nextRev,
            cmd.status,
          );
        }

        return {
          ok: true,
          sequence,
          entityRevision: nextRev,
          deduplicated: false,
          entry,
        };
      });
    },

    async recordOutcome(
      cmd: RecordOutcomeCommand,
    ): Promise<JournalWriteResult> {
      ensureOpen();
      if (cmd.caller.kind !== "host") {
        return {
          ok: false,
          code: "unauthorized",
          message: "Only the host validator may record outcomes",
        };
      }
      const timestamp = cmd.timestamp ?? new Date().toISOString();
      const digest = hashPayload({
        kind: "outcome-recorded",
        runId: cmd.runId,
        scopeRevision: cmd.scopeRevision,
        source: cmd.caller,
        unitId: cmd.unitId,
        objectiveId: cmd.objectiveId,
        attemptId: cmd.attemptId ?? null,
        observationId: cmd.observationId ?? null,
        verdict: cmd.verdict,
        settled: cmd.settled,
        blocker: cmd.blocker ?? null,
        untestedReason: cmd.untestedReason ?? null,
        evidenceRefs: cmd.evidenceRefs ?? [],
        legacyInvalid: cmd.legacyInvalid ?? false,
      });

      return writeTransaction(db, () => {
        const dup = checkIdempotency(cmd.runId, cmd.eventId, digest);
        if (dup) return dup;
        if (!requireScopeAdmitted(cmd.runId, cmd.scopeRevision)) {
          return {
            ok: false,
            code: "not-found",
            message: `Scope revision "${cmd.scopeRevision}" has not been admitted`,
          };
        }
        const sequence = nextSequence(cmd.runId, timestamp);
        const entry = JournalEntrySchema.parse({
          schemaVersion: JOURNAL_SCHEMA_VERSION,
          runId: cmd.runId,
          sequence,
          eventId: cmd.eventId,
          source: cmd.caller,
          scopeRevision: cmd.scopeRevision,
          timestamp,
          kind: "outcome-recorded",
          unitId: cmd.unitId,
          ...(cmd.objectiveId !== undefined
            ? { objectiveId: cmd.objectiveId }
            : {}),
          attemptId: cmd.attemptId ?? null,
          observationId: cmd.observationId ?? null,
          verdict: cmd.verdict,
          settled: cmd.settled,
          blocker: cmd.blocker ?? null,
          untestedReason: cmd.untestedReason ?? null,
          evidenceRefs: cmd.evidenceRefs ?? [],
          legacyInvalid: cmd.legacyInvalid ?? false,
        });
        insertEntry(entry, digest);
        return { ok: true, sequence, deduplicated: false, entry };
      });
    },

    async openReview(cmd: OpenReviewCommand): Promise<JournalWriteResult> {
      ensureOpen();
      if (cmd.caller.kind === "operator") {
        return {
          ok: false,
          code: "unauthorized",
          message: "Operators cannot open worker/lead review requests directly",
        };
      }
      const timestamp = cmd.timestamp ?? new Date().toISOString();
      const digest = hashPayload({
        kind: "review-opened",
        runId: cmd.runId,
        scopeRevision: cmd.scopeRevision,
        source: cmd.caller,
        requestId: cmd.requestId,
        affectedObjectiveIds: cmd.affectedObjectiveIds,
        affectedUnitIds: cmd.affectedUnitIds ?? [],
        triggeringEventId: cmd.triggeringEventId ?? null,
        prerequisiteId: cmd.prerequisiteId ?? null,
        accessBoundary: cmd.accessBoundary ?? null,
        reason: cmd.reason,
        question: cmd.question,
        neededDecision: cmd.neededDecision,
        decisionOwner: cmd.decisionOwner,
        evidenceRefs: cmd.evidenceRefs ?? [],
      });

      return writeTransaction(db, () => {
        const dup = checkIdempotency(cmd.runId, cmd.eventId, digest);
        if (dup) return dup;
        if (!requireScopeAdmitted(cmd.runId, cmd.scopeRevision)) {
          return {
            ok: false,
            code: "not-found",
            message: `Scope revision "${cmd.scopeRevision}" has not been admitted`,
          };
        }
        if (cmd.caller.kind === "worker") {
          const assigned = db
            .prepare(
              "SELECT objective_id FROM journal_assignments WHERE run_id = ? AND worker_id = ? AND status != 'superseded'",
            )
            .all(cmd.runId, cmd.caller.id) as Array<{ objective_id: string }>;
          const assignedSet = new Set(assigned.map((r) => r.objective_id));
          const inScope = cmd.affectedObjectiveIds.every((id) =>
            assignedSet.has(id),
          );
          if (!inScope) {
            return {
              ok: false,
              code: "unauthorized",
              message: `Worker ${cmd.caller.id} is not assigned to all affected objectives`,
            };
          }
        }

        const existing = db
          .prepare(
            "SELECT request_revision, owner_kind, owner_id FROM journal_reviews WHERE run_id = ? AND request_id = ?",
          )
          .get(cmd.runId, cmd.requestId) as
          | {
              request_revision: number;
              owner_kind: JournalParticipant["kind"];
              owner_id: string;
            }
          | undefined;
        if (existing) {
          return {
            ok: false,
            code: "revision-conflict",
            message: `Review request ${cmd.requestId} already exists`,
            currentRevision: existing.request_revision,
            currentOwner: { kind: existing.owner_kind, id: existing.owner_id },
          };
        }

        const sequence = nextSequence(cmd.runId, timestamp);
        const entry = JournalEntrySchema.parse({
          schemaVersion: JOURNAL_SCHEMA_VERSION,
          runId: cmd.runId,
          sequence,
          eventId: cmd.eventId,
          source: cmd.caller,
          scopeRevision: cmd.scopeRevision,
          timestamp,
          kind: "review-opened",
          requestId: cmd.requestId,
          requestRevision: 1,
          affectedObjectiveIds: cmd.affectedObjectiveIds,
          affectedUnitIds: cmd.affectedUnitIds ?? [],
          triggeringEventId: cmd.triggeringEventId ?? null,
          prerequisiteId: cmd.prerequisiteId ?? null,
          accessBoundary: cmd.accessBoundary ?? null,
          reason: cmd.reason,
          question: cmd.question,
          neededDecision: cmd.neededDecision,
          decisionOwner: cmd.decisionOwner,
          evidenceRefs: cmd.evidenceRefs ?? [],
        });
        insertEntry(entry, digest);
        db.prepare(
          "INSERT INTO journal_reviews (run_id, request_id, scope_revision, status, request_revision, owner_kind, owner_id, opened_by_kind, opened_by_id, affected_objectives_json) VALUES (?, ?, ?, 'open', 1, ?, ?, ?, ?, ?)",
        ).run(
          cmd.runId,
          cmd.requestId,
          cmd.scopeRevision,
          cmd.decisionOwner.kind,
          cmd.decisionOwner.id,
          cmd.caller.kind,
          cmd.caller.id,
          JSON.stringify(cmd.affectedObjectiveIds),
        );
        upsertPendingNotice(cmd.runId, cmd.decisionOwner, sequence, timestamp);

        return {
          ok: true,
          sequence,
          entityRevision: 1,
          deduplicated: false,
          entry,
        };
      });
    },

    async answerOrReferReview(
      cmd: AnswerOrReferReviewCommand,
    ): Promise<JournalWriteResult> {
      ensureOpen();
      const timestamp = cmd.timestamp ?? new Date().toISOString();
      const digest = hashPayload({
        kind: "review-answered",
        runId: cmd.runId,
        scopeRevision: cmd.scopeRevision,
        source: cmd.caller,
        requestId: cmd.requestId,
        expectedRequestRevision: cmd.expectedRequestRevision,
        reply: cmd.reply,
        nextOwner: cmd.nextOwner,
        evidenceRefs: cmd.evidenceRefs ?? [],
      });

      return writeTransaction(db, () => {
        const dup = checkIdempotency(cmd.runId, cmd.eventId, digest);
        if (dup) return dup;
        const review = db
          .prepare(
            "SELECT status, request_revision, owner_kind, owner_id FROM journal_reviews WHERE run_id = ? AND request_id = ?",
          )
          .get(cmd.runId, cmd.requestId) as
          | {
              status: string;
              request_revision: number;
              owner_kind: JournalParticipant["kind"];
              owner_id: string;
            }
          | undefined;
        if (!review) {
          return {
            ok: false,
            code: "not-found",
            message: `Review request ${cmd.requestId} not found`,
          };
        }
        const currentOwner: JournalParticipant = {
          kind: review.owner_kind,
          id: review.owner_id,
        };
        if (review.status !== "open") {
          return {
            ok: false,
            code: "closed",
            message: `Review request ${cmd.requestId} is already closed`,
            currentRevision: review.request_revision,
            currentOwner,
          };
        }
        if (!participantEquals(cmd.caller, currentOwner)) {
          return {
            ok: false,
            code: "unauthorized",
            message: `Caller ${cmd.caller.kind}:${cmd.caller.id} is not the current decision owner (${currentOwner.kind}:${currentOwner.id})`,
            currentRevision: review.request_revision,
            currentOwner,
          };
        }
        if (cmd.expectedRequestRevision !== review.request_revision) {
          return {
            ok: false,
            code: "revision-conflict",
            message: `Review ${cmd.requestId} expected revision ${cmd.expectedRequestRevision}, actual ${review.request_revision}`,
            currentRevision: review.request_revision,
            currentOwner,
          };
        }

        const nextRev = review.request_revision + 1;
        const sequence = nextSequence(cmd.runId, timestamp);
        const entry = JournalEntrySchema.parse({
          schemaVersion: JOURNAL_SCHEMA_VERSION,
          runId: cmd.runId,
          sequence,
          eventId: cmd.eventId,
          source: cmd.caller,
          scopeRevision: cmd.scopeRevision,
          timestamp,
          kind: "review-answered",
          requestId: cmd.requestId,
          requestRevision: nextRev,
          reply: cmd.reply,
          nextOwner: cmd.nextOwner,
          evidenceRefs: cmd.evidenceRefs ?? [],
        });
        insertEntry(entry, digest);
        db.prepare(
          "UPDATE journal_reviews SET request_revision = ?, owner_kind = ?, owner_id = ? WHERE run_id = ? AND request_id = ?",
        ).run(
          nextRev,
          cmd.nextOwner.kind,
          cmd.nextOwner.id,
          cmd.runId,
          cmd.requestId,
        );
        upsertPendingNotice(cmd.runId, cmd.nextOwner, sequence, timestamp);
        return {
          ok: true,
          sequence,
          entityRevision: nextRev,
          deduplicated: false,
          entry,
        };
      });
    },

    async closeOrWithdrawReview(
      cmd: CloseOrWithdrawReviewCommand,
    ): Promise<JournalWriteResult> {
      ensureOpen();
      if (cmd.caller.kind !== "host") {
        return {
          ok: false,
          code: "unauthorized",
          message: "Only the host may close or withdraw a review request",
        };
      }
      const timestamp = cmd.timestamp ?? new Date().toISOString();
      const digest = hashPayload({
        kind: "review-closed",
        runId: cmd.runId,
        scopeRevision: cmd.scopeRevision,
        source: cmd.caller,
        requestId: cmd.requestId,
        expectedRequestRevision: cmd.expectedRequestRevision,
        disposition: cmd.disposition,
        reason: cmd.reason,
      });

      return writeTransaction(db, () => {
        const dup = checkIdempotency(cmd.runId, cmd.eventId, digest);
        if (dup) return dup;
        const review = db
          .prepare(
            "SELECT status, request_revision, owner_kind, owner_id FROM journal_reviews WHERE run_id = ? AND request_id = ?",
          )
          .get(cmd.runId, cmd.requestId) as
          | {
              status: string;
              request_revision: number;
              owner_kind: JournalParticipant["kind"];
              owner_id: string;
            }
          | undefined;
        if (!review) {
          return {
            ok: false,
            code: "not-found",
            message: `Review request ${cmd.requestId} not found`,
          };
        }
        const currentOwner: JournalParticipant = {
          kind: review.owner_kind,
          id: review.owner_id,
        };
        if (review.status !== "open") {
          return {
            ok: false,
            code: "closed",
            message: `Review request ${cmd.requestId} is already closed`,
            currentRevision: review.request_revision,
            currentOwner,
          };
        }
        if (cmd.expectedRequestRevision !== review.request_revision) {
          return {
            ok: false,
            code: "revision-conflict",
            message: `Review ${cmd.requestId} expected revision ${cmd.expectedRequestRevision}, actual ${review.request_revision}`,
            currentRevision: review.request_revision,
            currentOwner,
          };
        }

        const nextRev = review.request_revision + 1;
        const sequence = nextSequence(cmd.runId, timestamp);
        const entry = JournalEntrySchema.parse({
          schemaVersion: JOURNAL_SCHEMA_VERSION,
          runId: cmd.runId,
          sequence,
          eventId: cmd.eventId,
          source: cmd.caller,
          scopeRevision: cmd.scopeRevision,
          timestamp,
          kind: "review-closed",
          requestId: cmd.requestId,
          requestRevision: nextRev,
          disposition: cmd.disposition,
          reason: cmd.reason,
        });
        insertEntry(entry, digest);
        db.prepare(
          "UPDATE journal_reviews SET status = 'closed', request_revision = ? WHERE run_id = ? AND request_id = ?",
        ).run(nextRev, cmd.runId, cmd.requestId);
        return {
          ok: true,
          sequence,
          entityRevision: nextRev,
          deduplicated: false,
          entry,
        };
      });
    },

    async inspectRun(
      runId: string,
      caller: JournalParticipant,
    ): Promise<JournalAvailability> {
      ensureOpen();
      return readTransaction(db, () => loadReducedRun(runId, caller));
    },

    async readSummary(
      runId: string,
      caller: JournalParticipant,
      opts?: { scopeRevision?: string },
    ): Promise<JournalSummaryView | JournalUnavailable> {
      ensureOpen();
      return readTransaction(db, () => {
        const availability = loadReducedRun(runId, caller);
        if (!availability.available) return availability;
        const summary = buildJournalSummaryView(
          availability.journal,
          opts?.scopeRevision,
        );
        if (!summary) {
          return {
            available: false,
            state: "journal-unavailable",
            runId,
            reason: "Requested scope revision is not available in this run",
          };
        }
        return summary;
      });
    },

    async readObjectiveDetail(
      runId: string,
      caller: JournalParticipant,
      objectiveId: string,
      opts?: { scopeRevision?: string },
    ): Promise<JournalObjectiveDetailView | JournalUnavailable> {
      ensureOpen();
      return readTransaction(db, () => {
        const availability = loadReducedRun(runId, caller);
        if (!availability.available) return availability;
        const scopeRevision =
          opts?.scopeRevision ?? availability.journal.activeScopeRevision;
        if (!scopeRevision) {
          return {
            available: false,
            state: "journal-unavailable",
            runId,
            reason: "No active scope revision in this run",
          };
        }
        const scope = availability.journal.revisions[scopeRevision];
        if (!scope) {
          return {
            available: false,
            state: "journal-unavailable",
            runId,
            reason: `Scope revision "${scopeRevision}" not found`,
          };
        }
        const objective =
          scope.objectives.find((o) => o.objectiveId === objectiveId) ?? null;
        const reviews = objective
          ? scope.reviews.filter((r) =>
              r.affectedObjectiveIds.includes(objectiveId),
            )
          : [];
        return {
          available: true,
          found: objective !== null,
          runId,
          scopeRevision,
          sequence: availability.journal.headSequence,
          objective,
          reviews,
        };
      });
    },

    async readChanges(
      runId: string,
      caller: JournalParticipant,
      opts: { afterSequence: number; upToSequence?: number; limit?: number },
    ): Promise<JournalChangesPage | JournalUnavailable> {
      ensureOpen();
      const limit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
      return readTransaction(db, () => {
        const run = db
          .prepare("SELECT head_sequence FROM journal_runs WHERE run_id = ?")
          .get(runId) as { head_sequence: number } | undefined;
        if (!run) {
          return {
            available: false,
            state: "journal-unavailable",
            runId,
            reason: "No task journal was recorded for this run",
          };
        }
        const upperBound = Math.min(
          opts.upToSequence ?? run.head_sequence,
          run.head_sequence,
        );
        const rows = db
          .prepare(
            "SELECT entry_json FROM journal_entries WHERE run_id = ? AND sequence > ? AND sequence <= ? ORDER BY sequence ASC LIMIT ?",
          )
          .all(runId, opts.afterSequence, upperBound, limit + 1) as Array<{
          entry_json: string;
        }>;
        const hasMore = rows.length > limit;
        const slice = hasMore ? rows.slice(0, limit) : rows;
        const rawEntries = slice.map((row) =>
          JournalEntrySchema.parse(JSON.parse(row.entry_json)),
        );
        const lastRawSeq =
          rawEntries.length > 0
            ? (rawEntries[rawEntries.length - 1]?.sequence ?? null)
            : null;
        const entries = filterEntriesForCaller(rawEntries, caller);
        return {
          available: true,
          runId,
          afterSequence: opts.afterSequence,
          upperBoundSequence: upperBound,
          entries,
          hasMore,
          nextCursor: hasMore ? lastRawSeq : null,
        };
      });
    },

    async peekPendingNotice(
      runId: string,
      recipient: JournalParticipant,
    ): Promise<JournalPendingNotice> {
      ensureOpen();
      return readTransaction(db, () => {
        const row = db
          .prepare(
            "SELECT latest_sequence, acknowledged_sequence FROM journal_pending_notices WHERE run_id = ? AND recipient_kind = ? AND recipient_id = ?",
          )
          .get(runId, recipient.kind, recipient.id) as
          | { latest_sequence: number; acknowledged_sequence: number }
          | undefined;
        if (!row || row.latest_sequence <= row.acknowledged_sequence) {
          return {
            runId,
            recipient,
            pending: false,
            latestSequence: row?.latest_sequence ?? 0,
            acknowledgedSequence: row?.acknowledged_sequence ?? 0,
            actionableRequests: [],
          };
        }
        const availability = loadReducedRun(runId, recipient);
        if (
          !availability.available ||
          !availability.journal.activeScopeRevision
        ) {
          return {
            runId,
            recipient,
            pending: false,
            latestSequence: row.latest_sequence,
            acknowledgedSequence: row.acknowledged_sequence,
            actionableRequests: [],
          };
        }
        const scope =
          availability.journal.revisions[
            availability.journal.activeScopeRevision
          ];
        const actionableRequests = (scope?.reviews ?? []).filter(
          (r) =>
            r.status === "open" &&
            participantEquals(r.decisionOwner, recipient),
        );
        return {
          runId,
          recipient,
          pending: actionableRequests.length > 0,
          latestSequence: row.latest_sequence,
          acknowledgedSequence: row.acknowledged_sequence,
          actionableRequests,
        };
      });
    },

    async acknowledgeNotice(
      runId: string,
      recipient: JournalParticipant,
      throughSequence: number,
    ): Promise<{ acknowledgedSequence: number; remainingPending: boolean }> {
      ensureOpen();
      return writeTransaction(db, () => {
        const row = db
          .prepare(
            "SELECT latest_sequence, acknowledged_sequence FROM journal_pending_notices WHERE run_id = ? AND recipient_kind = ? AND recipient_id = ?",
          )
          .get(runId, recipient.kind, recipient.id) as
          | { latest_sequence: number; acknowledged_sequence: number }
          | undefined;
        if (!row) {
          return { acknowledgedSequence: 0, remainingPending: false };
        }
        const nextAck = Math.max(row.acknowledged_sequence, throughSequence);
        db.prepare(
          "UPDATE journal_pending_notices SET acknowledged_sequence = ? WHERE run_id = ? AND recipient_kind = ? AND recipient_id = ?",
        ).run(nextAck, runId, recipient.kind, recipient.id);
        return {
          acknowledgedSequence: nextAck,
          remainingPending: row.latest_sequence > nextAck,
        };
      });
    },

    async checkCloseout(
      runId: string,
      reviewedSequence: number,
    ): Promise<JournalCloseoutCheck> {
      ensureOpen();
      return readTransaction(db, () => {
        const run = db
          .prepare(
            "SELECT head_sequence, active_scope_revision FROM journal_runs WHERE run_id = ?",
          )
          .get(runId) as
          | { head_sequence: number; active_scope_revision: string | null }
          | undefined;
        if (!run) {
          return {
            runId,
            reviewedSequence,
            headSequence: 0,
            accepted: false,
            reason: "journal-unavailable",
            missedSequences: 0,
            completeRun: false,
            pendingDecisions: 0,
          };
        }
        const availability = loadReducedRun(runId, {
          kind: "host",
          id: "closeout",
        });
        const scope =
          availability.available && availability.journal.activeScopeRevision
            ? availability.journal.revisions[
                availability.journal.activeScopeRevision
              ]
            : undefined;
        const missedSequences = Math.max(
          0,
          run.head_sequence - reviewedSequence,
        );
        const upToDate = reviewedSequence === run.head_sequence;
        return {
          runId,
          reviewedSequence,
          headSequence: run.head_sequence,
          accepted: upToDate,
          reason: upToDate ? "up-to-date" : "stale-sequence",
          missedSequences,
          completeRun: scope?.summary.completeRun ?? false,
          pendingDecisions: scope?.summary.pendingDecisions ?? 0,
        };
      });
    },

    async listEntries(
      runId: string,
      caller: JournalParticipant,
      opts?: { afterSequence?: number; limit?: number },
    ): Promise<JournalEntry[]> {
      ensureOpen();
      const afterSequence = opts?.afterSequence ?? 0;
      const limit = Math.min(Math.max(opts?.limit ?? 100, 1), 500);
      return readTransaction(db, () => {
        const rows = db
          .prepare(
            "SELECT entry_json FROM journal_entries WHERE run_id = ? AND sequence > ? ORDER BY sequence ASC LIMIT ?",
          )
          .all(runId, afterSequence, limit) as Array<{ entry_json: string }>;
        const entries = rows.map((row) =>
          JournalEntrySchema.parse(JSON.parse(row.entry_json)),
        );
        return filterEntriesForCaller(entries, caller);
      });
    },

    close() {
      if (!closed) {
        closed = true;
        db.close();
      }
    },
  };
}
