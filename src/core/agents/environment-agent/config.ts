import { z } from "zod";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";
import { RESPONSE_TOOL_NAME } from "../../tools/response";
import {
  buildEnvironmentPrompt,
  buildEnvironmentSystemPrompt,
} from "../specialized/environment/prompts";
import {
  type DevEnvironmentConfig,
  type EnvironmentAgentInput,
  type EnvironmentResult,
  EnvironmentResultSchema,
} from "../specialized/environment/types";

type EnvironmentInput = Pick<EnvironmentAgentInput, "cwd" | "config">;

const EnvironmentInputSchema: z.ZodType<EnvironmentInput> = z.object({
  cwd: z.string().describe("Root path of the cloned repository"),
  config: z.custom<DevEnvironmentConfig>().optional(),
});

const ENVIRONMENT_TOOLS = [
  "read_file",
  "list_files",
  "grep",
  "create_file",
  "update_file",
  "execute_command",
  // Web search tools — look up tool installation, environment configuration docs
  "web_search",
  "get_page",
] as const;

/** It has no step cap and ends on `response`, which sits before the web tools in its roster. */
export const environmentAgentConfig = defineAgentConfig<
  ApexNames,
  EnvironmentInput,
  EnvironmentResult
>({
  name: "environment-agent",
  description:
    "Starts and validates a repository's development environment and reports how to reach it.",
  input: EnvironmentInputSchema,
  prompt: {
    build: (input) => ({
      system: buildEnvironmentSystemPrompt(),
      task: buildEnvironmentPrompt(input.cwd, input.config),
    }),
  },
  tools: ENVIRONMENT_TOOLS,
  skills: [],
  output: EnvironmentResultSchema,
  reportError: false,
  limits: {},
  hooks: {
    activeTools: (_input, tools) => {
      const at = tools.indexOf("execute_command") + 1;
      return [...tools.slice(0, at), RESPONSE_TOOL_NAME, ...tools.slice(at)];
    },
  },
});
