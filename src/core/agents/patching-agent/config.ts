import { z } from "zod";
import { type ApexNames, defineAgentConfig } from "../../registry/agentConfig";
import {
  LEGACY_PATCHING_SYSTEM_PROMPT,
  PATCHING_SYSTEM_PROMPT,
} from "./prompts";
import { patchingTask } from "./task";
import {
  DependencyUpgradeDetailsSchema,
  OUT_OF_REPO_CATEGORIES,
  type PatchingInput,
  type PatchResult,
  PatchResultSchema,
  RemediationInstructionsSchema,
  RemediationUnavailableSchema,
  UNAVAILABLE_PERMANENCE,
  type VulnerabilityDetails,
} from "./types";

/**
 * Tools available to the autonomous patching agent.
 * Mirrors a Cursor / Claude Code coding loop: explore, research, todo,
 * multi-file edit, git self-check, verify, structured finalize.
 */
export const LEGACY_PATCHING_TOOLS = [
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

export const PATCHING_TOOLS = [
  ...LEGACY_PATCHING_TOOLS.filter(
    (name) => name !== "create_task" && name !== "update_task",
  ),
  "update_plan",
] as const;

/** The patching agent's tools, ending in the `response` tool. */
export const PATCHING_ACTIVE_TOOLS = [...PATCHING_TOOLS, "response"] as const;

const VulnerabilityDetailsSchema: z.ZodType<VulnerabilityDetails> = z.object({
  issueId: z.string().min(1).optional(),
  name: z.string(),
  severity: z.string(),
  description: z.string(),
  location: z.string().optional(),
  startLineNumber: z.number().nullable().optional(),
  endLineNumber: z.number().nullable().optional(),
  cweMapping: z.array(z.string()).optional(),
  dataflowAnalysis: z.unknown().optional(),
  poc: z.object({ fileName: z.string(), contents: z.string() }).optional(),
  context: z
    .array(
      z.object({
        title: z.string(),
        status: z.enum(["available", "missing", "failed", "not_applicable"]),
        reason: z.string().optional(),
        body: z.string().optional(),
      }),
    )
    .optional(),
});

export const PatchingInputSchema: z.ZodType<PatchingInput> = z.object({
  cwd: z.string().describe("Root path of the cloned repository"),
  vulnerability: VulnerabilityDetailsSchema,
});

/**
 * Checks that `details` and `filesChanged` fit the declared category and
 * permanence. An answer without a category is accepted as before.
 */
export function validatePatchResult(answer: PatchResult): string | undefined {
  const { category, permanence, details, filesChanged } = answer;
  if (!category) {
    return details || permanence
      ? "Set category whenever you set permanence or details."
      : undefined;
  }
  if (permanence && UNAVAILABLE_PERMANENCE.includes(permanence)) {
    if (filesChanged.length > 0) {
      return `permanence ${permanence} means no remediation was produced, so filesChanged must be empty.`;
    }
    return RemediationUnavailableSchema.safeParse(details).success
      ? undefined
      : `permanence ${permanence} needs details with the reason: { reason, nextAction? }.`;
  }
  if (category === "source_code") {
    if (details) return "Omit details for a source_code remediation.";
    return filesChanged.length > 0
      ? undefined
      : "A source_code remediation must change at least one file; if the fix is not in code, choose the category that fits.";
  }
  if (OUT_OF_REPO_CATEGORIES.includes(category) && filesChanged.length > 0) {
    return `A ${category} remediation is applied outside the repository, so filesChanged must be empty; revert your edits or choose another category.`;
  }
  if (!OUT_OF_REPO_CATEGORIES.includes(category) && filesChanged.length === 0) {
    return `A ${category} remediation must change at least one repository file; if the change is made outside the repository, choose the category that fits.`;
  }
  if (category === "dependency_upgrade") {
    return DependencyUpgradeDetailsSchema.safeParse(details).success
      ? undefined
      : "A dependency_upgrade remediation needs details: { ecosystem, package, fromVersion, toVersion, viaDirectDependency?, manifestPath, breakingChangeNotes }.";
  }
  return RemediationInstructionsSchema.safeParse(details).success
    ? undefined
    : `A ${category} remediation needs details: { summary, steps, requiredPermissions, operationalImpact, requiredInputs, target? }.`;
}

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
  hooks: {
    cwd: (input) => input.cwd,
    validateResponse: (_input, answer) => validatePatchResult(answer),
  },
});

export const legacyPatchingAgentConfig = defineAgentConfig<
  ApexNames,
  PatchingInput,
  PatchResult
>({
  ...patchingAgentConfig,
  tools: LEGACY_PATCHING_TOOLS,
  prompt: {
    system: LEGACY_PATCHING_SYSTEM_PROMPT,
    task: (input, run) => patchingTask(input, run, true),
  },
});
