import { z } from "zod";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";
import { buildFindingJudgePrompt, findingJudgeSystemPrompt } from "./prompts";
import {
  type FindingJudgeAgentOutput,
  type FindingJudgeInput,
  FindingJudgeOutputSchema,
} from "./types";

export interface FindingJudgeConfigInput {
  finding: FindingJudgeInput;
  target?: string;
}

const FindingJudgeConfigInputSchema = z.object({
  finding: z.object({
    pocScript: z.string(),
    pocType: z.enum(["bash", "python", "javascript"]),
    pocPath: z.string().optional(),
    target: z.string().optional(),
    pocEnvironment: z.array(z.string()).optional(),
    pocOutput: z.object({
      stdout: z.string(),
      stderr: z.string(),
      exitCode: z.number(),
    }),
    claim: z.object({
      title: z.string(),
      description: z.string(),
      impact: z.string(),
      evidence: z.string(),
      endpoint: z.string(),
      vulnerabilityClass: z.string().optional(),
    }),
  }),
  target: z.string().optional(),
});

export const findingJudgeConfig = defineAgentConfig<
  ApexNames,
  FindingJudgeConfigInput,
  FindingJudgeAgentOutput
>({
  name: "finding-judge",
  description:
    "Independently re-checks a claimed vulnerability and its proof of concept before it is filed.",
  input: FindingJudgeConfigInputSchema,
  tools: [
    "execute_command",
    "http_request",
    "read_file",
    "list_files",
    "grep",
    "web_search",
    "get_page",
    "browser_navigate",
    "browser_snapshot",
    "browser_evaluate",
    "browser_screenshot",
  ],
  skills: [],
  connectors: "none",
  output: FindingJudgeOutputSchema,
  reportError: false,
  limits: { steps: 60 },
  prompt: {
    build: (input, run) => {
      if (!run) throw new Error("finding-judge needs its run context");
      return {
        system: findingJudgeSystemPrompt(run.callbackDomains),
        task: buildFindingJudgePrompt({
          ...input.finding,
          target:
            input.finding.target ?? input.target ?? run.session.targets[0],
        }),
      };
    },
  },
  hooks: {
    target: (input, run) =>
      input.finding.target ?? input.target ?? run?.session.targets[0],
    subagentId: (_input, run) => run.subagentId ?? "finding-judge",
    subagentName: (_input, run) => run.subagentName ?? "Finding Judge",
  },
});
