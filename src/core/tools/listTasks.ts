import { tool } from "ai";
import { z } from "zod";
import {
  listTasks as coreListTasks,
  summarizeTasks,
  type TaskListOptions,
  type TaskSummary,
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
  summary: TaskSummary;
  nextCursor?: number | null;
};

export function listTasksTool(ctx: ToolContext) {
  return tool<TaskListOptions, ListTasksResult>({
    description: ctx.taskStore
      ? "Read shared tasks for this run, including owners, revisions, progress and blockers. Read before creating duplicate work or claiming an unassigned task. Use each returned revision as expectedRevision when updating. Filter by status or ownerId (null means unassigned). Results contain at most limit tasks, default 50 and maximum 100. Pass nextCursor as afterId with the same filters to read the next page. A null nextCursor means the last page. The summary counts all tasks in the run, before filters and pagination."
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
          ownerId: z
            .string()
            .min(1)
            .nullable()
            .optional()
            .describe("Assigned session, or null for unassigned tasks"),
          afterId: z
            .number()
            .int()
            .nonnegative()
            .optional()
            .describe("Cursor returned as nextCursor by the previous page"),
          limit: z
            .number()
            .int()
            .min(1)
            .max(100)
            .optional()
            .describe("Maximum tasks to return, defaults to 50"),
        })
      : listTasksInputSchema,
    execute: async (options): Promise<ListTasksResult> => {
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
        if (ctx.taskStore) {
          const page = await ctx.taskStore.list(options);
          return {
            success: true,
            tasks: page.tasks.map((task) => ({
              id: task.id,
              subject: task.subject,
              status: task.status,
              objective: task.objective,
              technique: task.technique,
              result: task.result,
              ownerId: task.ownerId,
              revision: task.revision,
              description: task.description,
              observation: task.observation,
            })),
            summary: page.summary,
            nextCursor: page.nextCursor,
          };
        }
        const allTasks = coreListTasks(ctx.tasksDir!);
        const filtered = options.status
          ? allTasks.filter((task) => task.status === options.status)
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
