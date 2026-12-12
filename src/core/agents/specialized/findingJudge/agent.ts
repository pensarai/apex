import type { SpecializedAgentInput } from "../../../harness";
import { AgentRuntime } from "../../../harness/agentRuntime";
import { nativeClassDefinition } from "../../../harness/agentSpawn";
import {
  type FindingJudgeConfigInput,
  findingJudgeConfig,
} from "../../finding-judge/config";
import type {
  FindingJudgeAgentOutput,
  FindingJudgeInput,
} from "../../finding-judge/types";

export interface FindingJudgeAgentInput extends SpecializedAgentInput {
  finding: FindingJudgeInput;
  target?: string;
}

export class FindingJudgeAgent extends AgentRuntime<
  FindingJudgeAgentInput,
  FindingJudgeAgentOutput,
  unknown
> {
  constructor(opts: FindingJudgeAgentInput) {
    super(
      nativeClassDefinition<
        FindingJudgeAgentInput,
        FindingJudgeConfigInput,
        FindingJudgeAgentOutput
      >(findingJudgeConfig, opts),
      opts,
    );
  }
}
