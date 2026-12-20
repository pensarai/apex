import { randomUUID } from "node:crypto";
import { tool } from "ai";
import { z } from "zod";
import { JournalParticipantSchema, ReviewDispositionSchema } from "../journal";
import type { ToolContext } from "./types";

const JOURNAL_UNAVAILABLE = {
  available: false,
  state: "journal-unavailable",
  reason: "Task journal is not enabled for this run",
} as const;

export function readTaskJournal(ctx: ToolContext) {
  return tool({
    description:
      "Read bounded views from the shared task journal (summary, single objective detail, or paginated changes after a sequence cursor). Never starts or resumes workers.",
    inputSchema: z.object({
      view: z
        .enum(["summary", "objective", "changes"])
        .describe(
          "Bounded view to read: summary counts + grouped pending decisions, detail for one objective, or changes after a sequence cursor",
        ),
      scopeRevision: z
        .string()
        .min(1)
        .optional()
        .describe("Optional scope revision (defaults to the active scope)"),
      objectiveId: z
        .string()
        .min(1)
        .optional()
        .describe('Required when view is "objective"'),
      afterSequence: z
        .number()
        .int()
        .nonnegative()
        .optional()
        .describe('Cursor for view "changes" (defaults to 0)'),
      upToSequence: z
        .number()
        .int()
        .nonnegative()
        .optional()
        .describe("Optional upper sequence bound for stable pagination"),
      limit: z
        .number()
        .int()
        .positive()
        .max(200)
        .optional()
        .describe('Maximum entries to return for view "changes" (max 200)'),
      toolCallDescription: z.string().optional(),
    }),
    execute: async ({
      view,
      scopeRevision,
      objectiveId,
      afterSequence,
      upToSequence,
      limit,
    }) => {
      const capability = ctx.taskJournal;
      if (!capability) return JOURNAL_UNAVAILABLE;
      const { store, runId, caller } = capability;

      if (view === "summary") {
        return store.readSummary(
          runId,
          caller,
          scopeRevision ? { scopeRevision } : undefined,
        );
      }

      if (view === "objective") {
        if (!objectiveId) {
          return {
            ok: false,
            error: "objectiveId is required when view is 'objective'",
          };
        }
        return store.readObjectiveDetail(
          runId,
          caller,
          objectiveId,
          scopeRevision ? { scopeRevision } : undefined,
        );
      }

      return store.readChanges(runId, caller, {
        afterSequence: afterSequence ?? 0,
        ...(upToSequence !== undefined ? { upToSequence } : {}),
        ...(limit !== undefined ? { limit } : {}),
      });
    },
  });
}

export function openJournalReview(ctx: ToolContext) {
  return tool({
    description:
      "Open a durable review request in the shared task journal for a decision or prerequisite affecting one or more objectives.",
    inputSchema: z.object({
      scopeRevision: z.string().min(1),
      requestId: z
        .string()
        .min(1)
        .optional()
        .describe("Stable request ID (generated if omitted)"),
      eventId: z
        .string()
        .min(1)
        .optional()
        .describe("Idempotency event ID (generated if omitted)"),
      prerequisiteId: z.string().min(1).nullable().optional(),
      accessBoundary: z.string().min(1).nullable().optional(),
      affectedObjectiveIds: z.array(z.string().min(1)).min(1),
      affectedUnitIds: z.array(z.string().min(1)).optional(),
      decisionOwner: JournalParticipantSchema,
      reason: z.string().min(1),
      question: z.string().min(1),
      neededDecision: z.string().min(1),
      toolCallDescription: z.string().optional(),
    }),
    execute: async ({
      scopeRevision,
      requestId,
      eventId,
      prerequisiteId,
      accessBoundary,
      affectedObjectiveIds,
      affectedUnitIds,
      decisionOwner,
      reason,
      question,
      neededDecision,
    }) => {
      const capability = ctx.taskJournal;
      if (!capability) return JOURNAL_UNAVAILABLE;
      const { store, runId, caller } = capability;
      return store.openReview({
        runId,
        scopeRevision,
        eventId: eventId ?? `evt-${randomUUID()}`,
        caller,
        requestId: requestId ?? `req-${randomUUID()}`,
        prerequisiteId: prerequisiteId ?? null,
        accessBoundary: accessBoundary ?? null,
        affectedObjectiveIds,
        ...(affectedUnitIds ? { affectedUnitIds } : {}),
        decisionOwner,
        reason,
        question,
        neededDecision,
      });
    },
  });
}

export function resolveJournalReview(ctx: ToolContext) {
  return tool({
    description:
      "Answer, refer, close, or withdraw a review request in the shared task journal using its current expected revision.",
    inputSchema: z.object({
      action: z.enum(["answer", "refer", "close"]),
      scopeRevision: z.string().min(1),
      requestId: z.string().min(1),
      expectedRequestRevision: z.number().int().positive(),
      eventId: z.string().min(1).optional(),
      reply: z
        .string()
        .min(1)
        .optional()
        .describe("Answer or referral note (required for answer/refer)"),
      nextOwner: JournalParticipantSchema.optional().describe(
        "Next decision owner (required for answer/refer)",
      ),
      disposition: ReviewDispositionSchema.optional().describe(
        "Close disposition: confirmed, withdrawn, superseded, or incomplete-final (required for close)",
      ),
      reason: z
        .string()
        .min(1)
        .optional()
        .describe("Close reason (required for close)"),
      toolCallDescription: z.string().optional(),
    }),
    execute: async ({
      action,
      scopeRevision,
      requestId,
      expectedRequestRevision,
      eventId,
      reply,
      nextOwner,
      disposition,
      reason,
    }) => {
      const capability = ctx.taskJournal;
      if (!capability) return JOURNAL_UNAVAILABLE;
      const { store, runId, caller } = capability;
      const resolvedEventId = eventId ?? `evt-${randomUUID()}`;

      if (action === "close") {
        if (!disposition || !reason) {
          return {
            ok: false,
            error: "disposition and reason are required when action is 'close'",
          };
        }
        return store.closeOrWithdrawReview({
          runId,
          scopeRevision,
          eventId: resolvedEventId,
          caller,
          requestId,
          expectedRequestRevision,
          disposition,
          reason,
        });
      }

      if (!reply || !nextOwner) {
        return {
          ok: false,
          error:
            "reply and nextOwner are required when action is 'answer' or 'refer'",
        };
      }

      return store.answerOrReferReview({
        runId,
        scopeRevision,
        eventId: resolvedEventId,
        caller,
        requestId,
        expectedRequestRevision,
        reply,
        nextOwner,
      });
    },
  });
}
