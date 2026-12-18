import { tool } from "ai";
import { planUpdateInputSchema } from "../harness/plan";
import type { ToolContext } from "./types";

export const PLAN_GUIDANCE =
  "Use a short plan for work with several meaningful steps or when the user asks. Skip trivial work. Write the whole current list, update it as steps finish or scope changes, and keep at most one step in progress. Do not mark unfinished work completed. After compaction or resume, read list_tasks before replacing a plan whose exact state is uncertain. Track your own work; each child owns its list.";

export function updatePlanTool(ctx: ToolContext) {
  const plan = ctx.plan;
  if (!plan) throw new Error("update_plan requires a recorded plan projection");
  return tool({
    description: `Replace your entire ordered progress plan. An empty list clears it; omitted rows are removed. ${PLAN_GUIDANCE}`,
    inputSchema: planUpdateInputSchema,
    execute: async (input, { toolCallId }) => plan.prepare(input, toolCallId),
  });
}
