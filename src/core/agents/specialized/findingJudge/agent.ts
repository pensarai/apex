import { stepCountIs } from "ai";
import { callbackDomains } from "../../../tools/backends/callbacks";
import { AgentRuntime } from "../../agentRuntime";
import { defineAgent } from "../../defineAgent";
import type { SpecializedAgentInput } from "../../offSecAgent";
import { trafficAvailable } from "../../offSecAgent/tools";
import { buildFindingJudgePrompt, findingJudgeSystemPrompt } from "./prompts";
import {
  type FindingJudgeAgentOutput,
  type FindingJudgeInput,
  FindingJudgeOutputSchema,
} from "./types";

export interface FindingJudgeAgentInput extends SpecializedAgentInput {
  finding: FindingJudgeInput;
  target?: string;
}

const FINDING_JUDGE_ACTIVE_TOOLS = [
  "execute_command",
  "http_request",
  "read_file",
  "list_files",
  "grep",
  "web_search",
  "get_page",
  "response",
] as const;

function resolveTarget(opts: FindingJudgeAgentInput): string | undefined {
  return opts.finding.target ?? opts.target ?? opts.session.targets[0];
}

export const findingJudgeDefinition = defineAgent<
  FindingJudgeAgentInput,
  FindingJudgeAgentOutput
>({
  name: "finding-judge",
  role: "judge",
  system: (opts) =>
    findingJudgeSystemPrompt(callbackDomains(opts), trafficAvailable(opts)),
  activeTools: (opts) => [
    ...FINDING_JUDGE_ACTIVE_TOOLS,
    ...(trafficAvailable(opts) ? ["search_traffic", "read_traffic"] : []),
  ],
  responseSchema: () => FindingJudgeOutputSchema,
  stopWhen: () => stepCountIs(60),
  target: resolveTarget,
  prompt: (opts) =>
    buildFindingJudgePrompt({ ...opts.finding, target: resolveTarget(opts) }),
  subagentId: (opts) => opts.subagentId ?? "finding-judge",
  subagentName: (opts) => opts.subagentName ?? "Finding Judge",
});

export class FindingJudgeAgent extends AgentRuntime<
  FindingJudgeAgentInput,
  FindingJudgeAgentOutput
> {
  constructor(opts: FindingJudgeAgentInput) {
    super(findingJudgeDefinition, {
      ...opts,
      trafficReadOwner: opts.finding.trafficOwner,
    });
  }
}
