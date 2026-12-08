import { stepCountIs } from "ai";
import { z } from "zod";
import {
  type ApexNames,
  defineAgentConfig,
  requireRun,
} from "../../registry/agentConfig";
import type { CodeAgentInput } from "../specialized/codeAgent/agent";
import {
  CODE_AGENT_EXTERNAL_SYSTEM_PROMPT,
  CODE_AGENT_SYSTEM_PROMPT,
} from "../specialized/codeAgent/prompts";

/** What the config reads of {@link CodeAgentInput}; a spawn by name supplies the objective as its task. */
export type CodeAgentConfigInput = Pick<CodeAgentInput, "codebasePath"> &
  Partial<
    Pick<
      CodeAgentInput,
      "objective" | "system" | "responseSchema" | "stopWhen" | "excludeTools"
    >
  >;

export function codeAgentTask(codebasePath: string, objective: string) {
  return `# Objective

${objective}

## Codebase
- **Path:** ${codebasePath}

Begin now. Orient yourself in the codebase, then accomplish the objective.`;
}

export const codeAgentConfig = defineAgentConfig<
  ApexNames,
  CodeAgentConfigInput,
  unknown
>({
  name: "code-agent",
  description:
    "Works one objective inside a codebase with read, search and whitebox analysis tools.",
  tools: [
    "read_file",
    "list_files",
    "grep",
    "execute_command",
    "profile_codebase",
    "query_whitebox_catalog",
    "run_code_query",
    "run_whitebox_scan",
    "create_whitebox_candidate",
    "update_whitebox_candidate",
    "list_whitebox_candidates",
    "start_whitebox_job",
    "poll_whitebox_job",
    "stop_whitebox_job",
    "read_whitebox_artifact",
    "http_request",
    "document_app",
    "document_endpoint",
    "web_search",
    "get_page",
  ],
  skills: [],
  connectors: "none",
  input: z.object({
    codebasePath: z.string().describe("Root directory to work in"),
  }),
  limits: {},
  reportError: false,
  prompt: {
    build: (input, run) => ({
      system:
        input.system ??
        (requireRun(run).findingPolicy === "external"
          ? CODE_AGENT_EXTERNAL_SYSTEM_PROMPT
          : CODE_AGENT_SYSTEM_PROMPT),
      task: codeAgentTask(input.codebasePath, requireObjective(input)),
    }),
  },
  output: (input) => input.responseSchema as z.ZodType | undefined,
  hooks: {
    activeTools: (input, tools) => {
      if (!input.excludeTools?.length) return tools;
      const excluded = new Set(input.excludeTools);
      return tools.filter((tool) => !excluded.has(tool));
    },
    stopWhen: (input) => input.stopWhen ?? stepCountIs(10000),
    withTask: (input, task) => ({ ...input, objective: task }),
  },
});

function requireObjective(input: CodeAgentConfigInput): string {
  if (input.objective === undefined)
    throw new Error(`code-agent has no objective for ${input.codebasePath}`);
  return input.objective;
}
