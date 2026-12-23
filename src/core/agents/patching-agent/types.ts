import { z } from "zod";
import type { SpecializedAgentInput } from "../../harness";

/** What kind of change resolves the finding. */
export const RemediationCategorySchema = z.enum([
  "source_code",
  "dependency_upgrade",
  "configuration",
  "cloud_infrastructure",
  "edge_mitigation",
  "manual_procedure",
]);
export type RemediationCategory = z.infer<typeof RemediationCategorySchema>;

/** CSAF-aligned: whether the remediation resolves the finding for good. */
export const RemediationPermanenceSchema = z.enum([
  "fix",
  "workaround",
  "mitigation",
  "none_available",
  "no_fix_planned",
]);
export type RemediationPermanence = z.infer<typeof RemediationPermanenceSchema>;

/** The permanence values that mean no remediation was produced. */
export const UNAVAILABLE_PERMANENCE: readonly RemediationPermanence[] = [
  "none_available",
  "no_fix_planned",
];

/** The permanence values of a temporary remediation, which leaves a lasting fix to recommend. */
export const TEMPORARY_PERMANENCE: readonly RemediationPermanence[] = [
  "workaround",
  "mitigation",
];

/** Categories applied outside the repository, so they change no files. */
export const OUT_OF_REPO_CATEGORIES: readonly RemediationCategory[] = [
  "cloud_infrastructure",
  "edge_mitigation",
  "manual_procedure",
];

export const DependencyUpgradeDetailsSchema = z.object({
  ecosystem: z.string().describe("Package ecosystem, e.g. npm, pypi, maven"),
  package: z.string().describe("The vulnerable package"),
  fromVersion: z.string().describe("Version the repository resolves today"),
  toVersion: z.string().describe("Smallest version that fixes the finding"),
  viaDirectDependency: z
    .string()
    .optional()
    .describe(
      "For a transitive dependency: the direct dependency upgraded to pull in the fix",
    ),
  manifestPath: z.string().describe("Manifest file that declares the change"),
  breakingChangeNotes: z
    .string()
    .describe("What the upgrade may break and what to check"),
});
export type DependencyUpgradeDetails = z.infer<
  typeof DependencyUpgradeDetailsSchema
>;

const STEPS_DESCRIPTION =
  "The steps in order, one entry per step, ending with how to confirm it";

export const RemediationInstructionsSchema = z.object({
  summary: z.string().describe("One paragraph: what to change and why"),
  steps: z
    .array(
      z.object({
        format: z
          .enum(["cli", "iac", "console"])
          .optional()
          .describe(
            "Only on stored versions whose content is one raw snippet: cli, iac or console",
          ),
        language: z
          .string()
          .optional()
          .describe("Language of a raw snippet, e.g. bash, hcl, yaml"),
        content: z
          .string()
          .min(1)
          .describe(
            "The step as markdown: what to do and where, with fenced code where it helps",
          ),
      }),
    )
    .min(1)
    .describe(STEPS_DESCRIPTION),
  requiredPermissions: z
    .array(z.string())
    .describe("Permissions the person applying it needs"),
  operationalImpact: z
    .string()
    .describe("Effect on running systems: downtime, traffic, side effects"),
  requiredInputs: z
    .array(
      z.object({
        name: z.string(),
        description: z.string(),
        discovery: z
          .string()
          .optional()
          .describe("Command or steps that find the value"),
      }),
    )
    .describe(
      "Values the customer must supply, such as the provider, account or resource the steps target",
    ),
  target: z
    .object({ provider: z.string(), resourceId: z.string() })
    .optional()
    .describe(
      "Only when the provided context identifies the exact resource; otherwise list it under requiredInputs",
    ),
});
export type RemediationInstructions = z.infer<
  typeof RemediationInstructionsSchema
>;

export const RemediationUnavailableSchema = z.object({
  reason: z.string().describe("Why no remediation could be produced"),
  nextAction: z
    .enum(["connect_repository", "needs_manual_review"])
    .optional()
    .describe("What the customer can do next"),
});
export type RemediationUnavailable = z.infer<
  typeof RemediationUnavailableSchema
>;

export const RemediationDetailsSchema = z.union([
  DependencyUpgradeDetailsSchema,
  RemediationInstructionsSchema,
  RemediationUnavailableSchema,
]);
export type RemediationDetails = z.infer<typeof RemediationDetailsSchema>;

/** Advice on the lasting fix, beside a remediation that is not it. Never tracked as a remediation. */
export const LongTermRecommendationSchema = z.object({
  change: z
    .string()
    .min(1)
    .describe(
      "The lasting fix as markdown: what to add or change and where, concrete enough to plan the work",
    ),
  category: RemediationCategorySchema.describe(
    "What kind of change the lasting fix is; it may differ from the remediation's own category",
  ),
  reason: z
    .string()
    .min(1)
    .describe(
      "Why it was not done in this remediation, e.g. needs a schema change, waits for a vendor release",
    ),
});
export type LongTermRecommendation = z.infer<
  typeof LongTermRecommendationSchema
>;

export const SelfCheckStatusSchema = z.enum(["passed", "failed", "not_run"]);
export type SelfCheckStatus = z.infer<typeof SelfCheckStatusSchema>;

const SelfCheckEntrySchema = z.object({
  status: SelfCheckStatusSchema,
  reason: z
    .string()
    .optional()
    .describe("Why it failed or was not run, e.g. no test command, no network"),
});

export const SelfCheckSchema = z.object({
  lint: SelfCheckEntrySchema,
  tests: SelfCheckEntrySchema,
  poc: SelfCheckEntrySchema,
});
export type SelfCheck = z.infer<typeof SelfCheckSchema>;

/** What the agent may submit: markdown steps only, so it cannot label one as a raw snippet. */
const SubmittedInstructionsSchema = RemediationInstructionsSchema.extend({
  steps: z
    .array(
      RemediationInstructionsSchema.shape.steps.element.pick({ content: true }),
    )
    .min(1)
    .describe(STEPS_DESCRIPTION),
});

/**
 * Structured result returned by the patching agent via the `response` tool.
 * `category`, `permanence`, `details`, `longTermRecommendation` and `selfCheck`
 * are optional so older consumers can ignore them.
 */
export const PatchResultSchema = z.object({
  filesChanged: z.array(
    z.object({
      filePath: z.string().describe("Path to the file that was changed"),
      changesDescription: z
        .string()
        .describe("Detailed description of the changes made to the file"),
    }),
  ),
  prTitle: z.string().describe("Title for the pull request"),
  prDescription: z.string().describe("Description for the pull request"),
  category: RemediationCategorySchema.optional(),
  permanence: RemediationPermanenceSchema.optional(),
  details: z
    .union([
      DependencyUpgradeDetailsSchema,
      SubmittedInstructionsSchema,
      RemediationUnavailableSchema,
    ])
    .optional()
    .describe(
      "dependency_upgrade: the upgrade facts; configuration, cloud_infrastructure, edge_mitigation, manual_procedure: the instructions; none_available or no_fix_planned: the reason. Omit for source_code.",
    ),
  longTermRecommendation: LongTermRecommendationSchema.optional().describe(
    "Only when this remediation is not the lasting fix, because that is architectural, too large for this change or out of your reach. Needs permanence mitigation or workaround.",
  ),
  selfCheck: SelfCheckSchema.optional().describe(
    "What you ran to verify the remediation and the outcome of each check",
  ),
});

export type PatchResult = z.infer<typeof PatchResultSchema>;

/**
 * Vulnerability details passed to the patching agent.
 */
export interface VulnerabilityDetails {
  /** The finding's id in Pensar, as its issue read tools take it; absent outside Pensar. */
  issueId?: string;
  name: string;
  severity: string;
  description: string;
  location?: string;
  startLineNumber?: number | null;
  endLineNumber?: number | null;
  cweMapping?: string[];
  dataflowAnalysis?: unknown;
  poc?: {
    fileName: string;
    contents: string;
  };
  /** Further sources the caller gathered, each with whether it was available. */
  context?: VulnerabilityContextSource[];
}

export type ContextSourceStatus =
  | "available"
  | "missing"
  | "failed"
  | "not_applicable";

/** One context source: its status and, when available, its text. Bodies are untrusted. */
export interface VulnerabilityContextSource {
  title: string;
  status: ContextSourceStatus;
  reason?: string;
  body?: string;
}

/**
 * What a patching run is about: the repository and the vulnerability.
 */
export interface PatchingInput {
  /** Root path of the cloned repository */
  cwd: string;

  /** Vulnerability details to patch */
  vulnerability: VulnerabilityDetails;

  /** False when the host blocks network access for shell commands; absent when it does not say. */
  networkAccess?: boolean;
}

/**
 * Input for the PatchingAgent constructor.
 */
export interface PatchingAgentInput
  extends SpecializedAgentInput,
    PatchingInput {}
