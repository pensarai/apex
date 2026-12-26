import { tool } from "ai";
import { z } from "zod";
import {
  listTasks as coreListTasks,
  summarizeTasks,
  type TaskStatus,
} from "../tasks";
import type { ToolContext } from "./types";

const listTasksInputSchema = z.object({
  status: z
    .enum(["pending", "in_progress", "completed", "failed"])
    .optional()
    .describe("Filter by status. Omit to list all tasks."),
});

type ListTasksResult = {
  success: boolean;
  error?: string;
  tasks: Array<{
    id: number;
    subject: string;
    status: string;
    objective: string;
    technique: string;
    result?: string;
    ownerId?: string | null;
    revision?: number;
    description?: string;
    observation?: string;
  }>;
  summary: {
    total: number;
    pending: number;
    in_progress: number;
    completed: number;
    failed: number;
    blocked: number;
  };
};

export function listTasksTool(ctx: ToolContext) {
  return tool({
    description: ctx.taskStore
      ? "Read shared tasks for this run, including owners, revisions, progress and blockers. Read before creating duplicate work or claiming an unassigned task. Use each returned revision as expectedRevision when updating. The summary counts all tasks even when status filters the displayed list."
      : `List your testing tasks with status summaries.

Call this to check coverage:
- BEFORE calling response — verify all tasks are completed or failed (zero pending/in_progress)
- Mid-run to see what's remaining and decide what to work on next
- After a failure to assess which alternative techniques are available

Returns tasks sorted by ID with per-status counts.`,
    inputSchema: ctx.taskStore
      ? listTasksInputSchema.extend({
          status: z
            .enum(["pending", "in_progress", "completed", "failed", "blocked"])
            .optional(),
        })
      : listTasksInputSchema,
    execute: async ({ status }): Promise<ListTasksResult> => {
      if (!ctx.taskStore && !ctx.tasksDir) {
        return {
          success: false,
          error: "Task system not available — tasksDir not configured",
          tasks: [],
          summary: {
            total: 0,
            pending: 0,
            in_progress: 0,
            completed: 0,
            failed: 0,
            blocked: 0,
          },
        };
      }

      try {
        // Load all tasks once, filter for display, derive summary from full set
        const allTasks = ctx.taskStore
          ? await ctx.taskStore.list()
          : coreListTasks(ctx.tasksDir!);
        const filtered = status
          ? allTasks.filter((t) => t.status === (status as TaskStatus))
          : allTasks;
        const summary = summarizeTasks(allTasks);

        return {
          success: true,
          tasks: filtered.map((t) => ({
            id: t.id,
            subject: t.subject,
            status: t.status,
            objective: t.objective,
            technique: t.technique,
            result: t.result,
            ...(ctx.taskStore
              ? {
                  ownerId: t.ownerId,
                  revision: t.revision,
                  description: t.description,
                  observation: t.observation,
                }
              : {}),
          })),
          summary,
        };
      } catch (err: unknown) {
        return {
          success: false,
          error: err instanceof Error ? err.message : String(err),
          tasks: [],
          summary: {
            total: 0,
            pending: 0,
            in_progress: 0,
            completed: 0,
            failed: 0,
            blocked: 0,
          },
        };
      }
    },
  });
}
