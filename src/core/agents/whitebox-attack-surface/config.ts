import { type StopCondition, type ToolSet, tool } from "ai";
import { z } from "zod";
import {
  type AgentRunContext,
  type ApexNames,
  defineAgentConfig,
} from "../../registry/agentConfig";
import { WHITEBOX_ATTACK_SURFACE_SYSTEM_PROMPT } from "../specialized/whiteboxAttackSurface/prompts";
import {
  type WhiteboxAttackSurfaceResult,
  WhiteboxAttackSurfaceResultSchema,
} from "../specialized/whiteboxAttackSurface/types";
import { buildWhiteboxPrompt, finalizeWhiteboxResult } from "./task";

const NAME = "whitebox-attack-surface";
const SUBMIT_RESULTS_TOOL_NAME = "submit_results";

/**
 * Safety cap on the agent loop. The run normally stops the instant
 * `submit_results` validates; this only guards against a model that never
 * produces a valid submission.
 */
const WHITEBOX_MAX_STEPS = 10_000;

export interface WhiteboxAttackSurfaceInput {
  /** Root path of the codebase to analyze */
  codebasePath: string;
  /** Known domains associated with the project — agents can map discovered apps to these. */
  domains?: string[];
}

export const WhiteboxAttackSurfaceInputSchema = z.object({
  codebasePath: z.string().describe("Root directory of the codebase to map"),
  domains: z
    .array(z.string())
    .optional()
    .describe("Known domains of the project, as hints for association"),
});

/** The `submit_results` tool stashes the model's validated payload here. */
export interface WhiteboxRun extends AgentRunContext {
  submission: { result: WhiteboxAttackSurfaceResult | null };
}

function requireRun(run: WhiteboxRun | undefined): WhiteboxRun {
  if (!run) throw new Error(`${NAME} needs a run context`);
  return run;
}

export const whiteboxAttackSurfaceConfig = defineAgentConfig<
  ApexNames,
  WhiteboxAttackSurfaceInput,
  unknown,
  WhiteboxRun
>({
  name: NAME,
  description:
    "Maps the apps, endpoints and cloud resources defined in a codebase.",
  input: WhiteboxAttackSurfaceInputSchema,
  prompt: {
    build: (input, run) => ({
      system: WHITEBOX_ATTACK_SURFACE_SYSTEM_PROMPT,
      task: buildWhiteboxPrompt(
        input.codebasePath,
        input.domains,
        requireRun(run).session.config?.prompt,
      ),
    }),
  },
  tools: [
    // Filesystem tools — for Phase 1 repo identification
    "read_file",
    "list_files",
    "grep",
    "document_app",
    "document_endpoint",
    // Orchestration — for Phase 2 app analysis
    "spawn_coding_agent",
  ],
  skills: [],
  connectors: "inherit",
  limits: { steps: WHITEBOX_MAX_STEPS },
  hooks: {
    setup: (_input, run) => ({ ...run, submission: { result: null } }),
    extraTools: (_input, run) => ({
      tools: {
        [SUBMIT_RESULTS_TOOL_NAME]: tool({
          description: `Submit the final whitebox attack surface analysis results.

Call this ONCE at the end with your complete structured findings.
This ends the agent run — make sure all data is included.`,
          inputSchema: WhiteboxAttackSurfaceResultSchema,
          execute: async (results) => {
            run.submission.result = results;
            return { success: true, message: "Results submitted." };
          },
        }),
      } satisfies ToolSet,
    }),
    // Stop on a *successful* submission, not merely on the tool call. A
    // `submit_results` call that fails schema validation never sets the result,
    // so the model gets another turn to fix and resubmit.
    stopWhen:
      (_input, run): StopCondition<ToolSet> =>
      () =>
        run.submission.result !== null,
    resolveResult: async (_input, _answer, stream, run) => {
      // Fail loud if the model called `submit_results` but no call validated,
      // rather than masking the discarded recon with an empty fallback.
      const steps = await stream.steps;
      const submitAttempted = steps.some((step) =>
        step.toolCalls.some(
          (call) => call.toolName === SUBMIT_RESULTS_TOOL_NAME,
        ),
      );
      return finalizeWhiteboxResult(
        requireRun(run).submission.result,
        submitAttempted,
      );
    },
  },
});
