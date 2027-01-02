import { stepCountIs } from "ai";
import { z } from "zod";
import { RECON_WORKER_TOOLS } from "../../attack-surface/reconToolset";
import type { SpecializedAgentInput } from "../../harness";
import {
  type ApexNames,
  defineAgentConfig,
  requireRun,
} from "../../registry/agentConfig";
import { getTaskStore } from "../../tasks";
import { buildCredentialsBlock } from "../generalized-attack-surface/prompts";
import { buildReconWorkerPrompt, RECON_WORKER_SYSTEM_PROMPT } from "./prompts";

const RECON_SHARED_TASKS_RULE =
  "Use list_tasks, create_task, and update_task on the shared task board to track recon leads, avoid duplicating work already claimed or completed by sibling workers, and record outcomes or blockers. If your prompt references an unassigned taskId from the lead, claim it with update_task (setting ownerId to your session ID and status to in_progress) and update that task as you work instead of creating a duplicate. That task is your goal: break it into steps yourself, revise them as you learn more, and check the outcome against the goal before you mark it completed. Create a step you want to track with yourself as ownerId so no one else picks it up, and leave a new task unowned only for work outside your assignment that someone else should take. If you cannot make progress on a task, set it to blocked and say what blocks you and the specific input you need: the lead is told and can help, so carry on with what you can still test rather than ending your run.";

export interface ReconWorkerInput extends SpecializedAgentInput {
  /** The scoped goal this worker was spawned to pursue. */
  goal: string;
  /** Origin (domain / IP / URL) the goal concerns, when applicable. */
  target?: string;
  /** Cloned-repo path the goal concerns, when applicable. */
  codebasePath?: string;
  /** Tool names to exclude from the default recon-worker roster. */
  excludeTools?: string[];
}

/** What the config reads of {@link ReconWorkerInput}; a spawn by name supplies the goal as its task. */
export type ReconWorkerConfigInput = Partial<
  Pick<
    ReconWorkerInput,
    "goal" | "target" | "codebasePath" | "excludeTools" | "stopWhen"
  >
>;

export const reconWorkerConfig = defineAgentConfig<
  ApexNames,
  ReconWorkerConfigInput,
  unknown
>({
  name: "recon-worker",
  description:
    "Pursues one scoped reconnaissance goal for the attack-surface orchestrator.",
  tools: [
    ...RECON_WORKER_TOOLS,
    "create_task",
    "update_task",
    "list_tasks",
    "send_message",
  ],
  skills: [],
  connectors: "inherit",
  input: z.object({
    target: z.string().optional().describe("Origin the goal concerns"),
    codebasePath: z
      .string()
      .optional()
      .describe("Cloned-repo path the goal concerns"),
    excludeTools: z.array(z.string()).optional(),
  }),
  limits: {},
  prompt: {
    build: (input, run) => {
      if (input.goal === undefined) throw new Error("recon-worker has no goal");
      const ctx = requireRun(run);
      const { session, credentialReferences } = ctx;
      const system = getTaskStore(ctx.subagentId ?? session.id)
        ? `${RECON_WORKER_SYSTEM_PROMPT}\n\n${RECON_SHARED_TASKS_RULE}`
        : RECON_WORKER_SYSTEM_PROMPT;
      return {
        system,
        task: buildReconWorkerPrompt(
          input.goal,
          input.target,
          input.codebasePath,
          buildCredentialsBlock(
            credentialReferences ?? [],
            session.config?.authenticationInstructions,
          ),
        ),
      };
    },
  },
  hooks: {
    target: (input) => input.target,
    activeTools: (input, tools) => {
      if (!input.excludeTools?.length) return tools;
      const excluded = new Set(input.excludeTools);
      return tools.filter((tool) => !excluded.has(tool));
    },
    stopWhen: (input) => input.stopWhen ?? stepCountIs(10000),
    withTask: (input, task) => ({ ...input, goal: task }),
    resolveResult: async (_input, _answer, stream, run) => {
      const failed = new Map<string, number>();
      for (const call of run?.toolCalls() ?? [])
        if (call.success === false)
          failed.set(call.toolName, (failed.get(call.toolName) ?? 0) + 1);
      const text = (await stream.text).trim();
      return failed.size
        ? `${text}\n\nTool calls that failed in this worker: ${[...failed]
            .map(([name, n]) => `${name} (${n})`)
            .join(", ")}.`
        : text;
    },
  },
});
