import { tool } from "ai";
import { z } from "zod";
import {
  updateTask as coreUpdateTask,
  type SharedTask,
  type UpdateTaskInput,
} from "../tasks";
import { resolveBackends } from "./backends/resolve";
import type { ToolContext } from "./types";

const updateTaskInputSchema = z.object({
  taskId: z.number().describe("The task ID to update"),
  status: z
    .enum(["in_progress", "completed", "failed"])
    .describe("New status for the task"),
  ownerId: z
    .string()
    .min(1)
    .nullable()
    .optional()
    .describe("Session to assign, or null to release ownership."),
  expectedRevision: z
    .number()
    .int()
    .positive()
    .optional()
    .describe("Revision returned by list_tasks. Required for shared updates."),
  result: z
    .string()
    .optional()
    .describe(
      "Outcome description — what was found or why the technique failed",
    ),
  observation: z
    .string()
    .optional()
    .describe("Intermediate observations or notes from testing"),
});

type UpdateTaskResult = {
  success: boolean;
  error?: string;
  /** Set when the task became blocked: whether the agent that started this one was told. */
  parentNotified?: boolean;
  message?: string;
  task?: {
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
  };
};

/** Tells the agent that started this one about a blocked task; an agent that delegates decides for its own board. */
async function notifyParentOfBlockedTask(
  ctx: ToolContext,
  task: SharedTask,
): Promise<boolean> {
  if (ctx.spawnableAgents?.length) return false;
  const sessions = resolveBackends(ctx).sessions;
  if (!sessions) return false;
  const reason = task.observation ?? task.result ?? "no reason recorded";
  try {
    const sent = await sessions.send(
      { sessionId: "parent" },
      `Task #${task.id} (${task.subject}) is blocked: ${reason}`.slice(0, 4000),
    );
    return !("refused" in sent);
  } catch {
    return false;
  }
}

export function updateTask(ctx: ToolContext) {
  const completedGuidance =
    ctx.findingPolicy === "external"
      ? "vulnerability identified with supporting evidence, OR conclusively determined the endpoint is not vulnerable / materiality is not met for this technique."
      : "vulnerability found and documented via document_vulnerability, OR conclusively determined the endpoint is not vulnerable / materiality is not met for this technique. Documentation is NOT required to complete a non-vulnerable task.";
  const sessionId =
    ctx.taskStore?.sessionId === undefined
      ? (ctx.subagentId ?? ctx.session.id)
      : ctx.taskStore.sessionId;
  const sessionPrefix = sessionId ? `Your session ID is ${sessionId}. ` : "";
  return tool<UpdateTaskInput & { taskId: number }, UpdateTaskResult>({
    description: ctx.taskStore
      ? `${sessionPrefix}Update shared task progress or ownership using its latest expectedRevision from list_tasks. Claim unassigned work by assigning your session before starting it. Only the owner or run owner may update work. Set blocked and explain the blocker in observation or result when you cannot make progress; the agent that started you is told and can help, so keep working on anything else you can. Record completion honestly. On a conflict, read list_tasks again before deciding what to change.`
      : `Update a task's status and record results.

Status transitions:
- "in_progress" — Set when you START testing a task. Pick one pending task at a time.
- "completed" — Set when testing is done: ${completedGuidance}
- "failed" — Set when the technique didn't work: rate limited, blocked by WAF, dead end, or approach not applicable. Then create a NEW task with an alternative technique.

Always include a result or observation explaining the outcome.`,
    inputSchema: ctx.taskStore
      ? updateTaskInputSchema.extend({
          taskId: z.number().int().positive().describe("Shared task ID"),
          expectedRevision: z
            .number()
            .int()
            .positive()
            .describe("Latest revision returned by list_tasks"),
          status: z
            .enum(["pending", "in_progress", "completed", "failed", "blocked"])
            .optional()
            .describe(
              "Task progress, omitted for an ownership or observation update",
            ),
          result: z.string().optional().describe("Work outcome or blocker"),
          observation: z
            .string()
            .optional()
            .describe("Progress notes or decision needed"),
        })
      : updateTaskInputSchema.omit({ ownerId: true, expectedRevision: true }),
    execute: async (
      { taskId, status, result, observation, expectedRevision, ownerId },
      { toolCallId },
    ): Promise<UpdateTaskResult> => {
      if (!ctx.taskStore && !ctx.tasksDir) {
        return {
          success: false,
          error: "Task system not available — tasksDir not configured",
        };
      }

      try {
        const input = {
          status,
          result,
          observation,
          ...(ctx.taskStore ? { expectedRevision, ownerId } : {}),
        };
        const task = ctx.taskStore
          ? await ctx.taskStore.update(taskId, input, toolCallId)
          : coreUpdateTask(ctx.tasksDir!, taskId, input);

        if (!task) {
          return {
            success: false,
            error: `Task ${taskId} not found`,
          };
        }

        // Record task lifecycle event in trace.jsonl
        ctx.traceWriter?.appendTaskRecord({
          action: "updated",
          taskId: task.id,
          data: {
            subject: task.subject,
            status: task.status,
            objective: task.objective,
            technique: task.technique,
            result: task.result,
            observation: task.observation,
          },
        });

        const blocked = ctx.taskStore !== undefined && status === "blocked";
        const parentNotified = blocked
          ? await notifyParentOfBlockedTask(ctx, task as SharedTask)
          : undefined;

        return {
          success: true,
          ...(parentNotified !== undefined
            ? {
                parentNotified,
                message: parentNotified
                  ? "The agent that started you was told this task is blocked. Continue with other work; its reply arrives as a message."
                  : "No agent was told this task is blocked.",
              }
            : {}),
          task: {
            id: task.id,
            subject: task.subject,
            status: task.status,
            objective: task.objective,
            technique: task.technique,
            result: task.result,
            ...(ctx.taskStore
              ? {
                  ownerId: task.ownerId,
                  revision: task.revision,
                  description: task.description,
                  observation: task.observation,
                }
              : {}),
          },
        };
      } catch (err: unknown) {
        return {
          success: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    },
  });
}
