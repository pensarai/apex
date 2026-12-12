import { z } from "zod";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";
import { PATCHING_SYSTEM_PROMPT } from "./prompts";
import { patchingTask } from "./task";
import {
  type PatchingInput,
  type PatchResult,
  PatchResultSchema,
  type VulnerabilityDetails,
} from "./types";

/**
 * Tools available to the autonomous patching agent.
 * Mirrors a Cursor / Claude Code coding loop: explore, research, todo,
 * multi-file edit, git self-check, verify, structured finalize.
 */
export const PATCHING_TOOLS = [
  "read_file",
  "list_files",
  "glob",
  "grep",
  "profile_codebase",
  "run_code_query",
  "web_search",
  "get_page",
  "create_task",
  "update_task",
  "list_tasks",
  "create_file",
  "update_file",
  "delete_file",
  "apply_patch",
  "git_status",
  "git_diff",
  "execute_command",
] as const;

/** The patching agent's tools, ending in the `response` tool. */
export const PATCHING_ACTIVE_TOOLS = [...PATCHING_TOOLS, "response"] as const;

const VulnerabilityDetailsSchema: z.ZodType<VulnerabilityDetails> = z.object({
  name: z.string(),
  severity: z.string(),
  description: z.string(),
  location: z.string().optional(),
  startLineNumber: z.number().nullable().optional(),
  endLineNumber: z.number().nullable().optional(),
  cweMapping: z.array(z.string()).optional(),
  dataflowAnalysis: z.unknown().optional(),
  poc: z.object({ fileName: z.string(), contents: z.string() }).optional(),
});

export const PatchingInputSchema: z.ZodType<PatchingInput> = z.object({
  cwd: z.string().describe("Root path of the cloned repository"),
  vulnerability: VulnerabilityDetailsSchema,
});

/**
 * The repository (`cwd`) is the agent's working directory: commands start
 * there and relative file-tool paths resolve against it, not against the
 * session root. It has no step cap and ends on `response`.
 */
export const patchingAgentConfig = defineAgentConfig<
  ApexNames,
  PatchingInput,
  PatchResult
>({
  name: "patching-agent",
  description:
    "Writes and verifies a code patch for a reported vulnerability in a cloned repository.",
  input: PatchingInputSchema,
  prompt: { system: PATCHING_SYSTEM_PROMPT, task: patchingTask },
  tools: PATCHING_TOOLS,
  skills: [],
  output: PatchResultSchema,
  reportError: false,
  limits: {},
  hooks: { cwd: (input) => input.cwd },
});
