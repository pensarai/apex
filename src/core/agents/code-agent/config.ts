import { type StopCondition, stepCountIs, type ToolSet } from "ai";
import { z } from "zod";
import { writtenEndpointFeedback } from "../../attack-surface/reconArtifacts";
import type { SpecializedAgentInput } from "../../harness";
import {
  type ApexNames,
  defineAgentConfig,
  requireRun,
} from "../../registry/agentConfig";
import type { ResponseValidator } from "../../tools/response";
import {
  CODE_AGENT_EXTERNAL_SYSTEM_PROMPT,
  CODE_AGENT_SYSTEM_PROMPT,
} from "./prompts";

export interface CodeAgentInput<_TResult = void> extends SpecializedAgentInput {
  /** Root path of the codebase to work in (absolute path) */
  codebasePath: string;
  /** The specific objective for this agent to accomplish */
  objective: string;
  /**
   * Zod schema for structured output via the `response` tool; `consume()`
   * then returns `_TResult`.
   */
  responseSchema?: z.ZodSchema;
  /** Refuses a `response` with feedback the agent corrects before it submits again. */
  validateResponse?: ResponseValidator;
  /** Directory this agent's own `document_endpoint` calls write to; its response is refused while any file it wrote there is invalid. */
  endpointArtifactsDir?: string;
  system?: string;
  /** Tool names to drop from the default toolset, e.g. `document_app`. */
  excludeTools?: string[];
}

/** What the config reads of {@link CodeAgentInput}; a spawn by name supplies the objective as its task. */
export type CodeAgentConfigInput = Pick<CodeAgentInput, "codebasePath"> &
  Partial<
    Pick<
      CodeAgentInput,
      | "objective"
      | "system"
      | "responseSchema"
      | "validateResponse"
      | "endpointArtifactsDir"
      | "stopWhen"
      | "excludeTools"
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
    "run_code_query",
    "create_whitebox_candidate",
    "http_request",
    "document_app",
    "document_endpoint",
  ],
  skills: [],
  connectors: "none",
  input: z.object({
    codebasePath: z.string().describe("Root directory to work in"),
    system: z.string().optional(),
    excludeTools: z.array(z.string()).optional(),
    responseSchema: z
      .custom<z.ZodSchema>((value) => value instanceof z.ZodType)
      .optional(),
    validateResponse: z
      .custom<ResponseValidator>((value) => typeof value === "function")
      .optional(),
    endpointArtifactsDir: z.string().optional(),
    stopWhen: z
      .custom<StopCondition<ToolSet>>((value) => typeof value === "function")
      .optional(),
  }),
  limits: {},
  reportError: false,
  recoverIncompleteResponse: true,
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
    validateResponse: async (input, answer, run) =>
      (input.endpointArtifactsDir && run
        ? await writtenEndpointFeedback(
            input.endpointArtifactsDir,
            run.toolCalls(),
          )
        : undefined) ?? input.validateResponse?.(answer),
    validatesResponse: (input) =>
      input.validateResponse !== undefined ||
      input.endpointArtifactsDir !== undefined,
    stopWhen: (input) => input.stopWhen ?? stepCountIs(10000),
    withTask: (input, task) => ({ ...input, objective: task }),
  },
});

function requireObjective(input: CodeAgentConfigInput): string {
  if (input.objective === undefined)
    throw new Error(`code-agent has no objective for ${input.codebasePath}`);
  return input.objective;
}
