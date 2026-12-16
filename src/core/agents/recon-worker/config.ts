import { stepCountIs } from "ai";
import { z } from "zod";
import { RECON_WORKER_TOOLS } from "../../attack-surface/reconToolset";
import type { CredentialReference } from "../../credentials";
import type { SpecializedAgentInput } from "../../harness";
import {
  type ApexNames,
  defineAgentConfig,
  requireRun,
} from "../../registry/agentConfig";
import { buildCredentialsBlock } from "../generalized-attack-surface/prompts";
import { buildReconWorkerPrompt, RECON_WORKER_SYSTEM_PROMPT } from "./prompts";

export interface ReconWorkerInput extends SpecializedAgentInput {
  /** The scoped goal this worker was spawned to pursue. */
  goal: string;
  /** Origin (domain / IP / URL) the goal concerns, when applicable. */
  target?: string;
  /** Cloned-repo path the goal concerns, when applicable. */
  codebasePath?: string;
  /** Tool names to exclude from the default recon-worker roster. */
  excludeTools?: string[];
  /** The workspace's credentials as references; the session's own when unset. */
  credentialReferences?: CredentialReference[];
}

/** What the config reads of {@link ReconWorkerInput}; a spawn by name supplies the goal as its task. */
export type ReconWorkerConfigInput = Partial<
  Pick<
    ReconWorkerInput,
    | "goal"
    | "target"
    | "codebasePath"
    | "excludeTools"
    | "stopWhen"
    | "credentialReferences"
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
  tools: [...RECON_WORKER_TOOLS, "send_message"],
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
      const { session } = requireRun(run);
      return {
        system: RECON_WORKER_SYSTEM_PROMPT,
        task: buildReconWorkerPrompt(
          input.goal,
          input.target,
          input.codebasePath,
          buildCredentialsBlock(
            input.credentialReferences ??
              session.credentialManager?.listReferences() ??
              [],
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
    resolveResult: async (_input, _answer, stream) =>
      (await stream.text).trim(),
  },
});
