import { z } from "zod";
import {
  VERIFICATION_DECISIONS,
  type VerificationDecision,
  type VerificationUnavailableReason,
} from "../../findings/verification";

export const FINDING_TYPES = [
  "vulnerability",
  "informational",
  "expected-behavior",
] as const;

export type FindingType = (typeof FINDING_TYPES)[number];

export interface FindingJudgeInput {
  /** The full POC script content */
  pocScript: string;
  /** Script language */
  pocType: "bash" | "python" | "javascript";
  /** Relative path to the persisted POC file, when available */
  pocPath?: string;
  /** Target URL/host being assessed */
  target?: string;
  /** Names of the environment variables the POC ran with, also set for the judge's commands */
  pocEnvironment?: string[];
  /** Origin (scheme + host) whose browser cookies the POC ran with, when useBrowserSession was true */
  pocCookieOrigin?: string;
  /** POC execution output */
  pocOutput: {
    stdout: string;
    stderr: string;
    exitCode: number;
  };
  /** The vulnerability claim to validate against */
  claim: {
    title: string;
    description: string;
    impact: string;
    evidence: string;
    endpoint: string;
    vulnerabilityClass?: string;
  };
}

const ImpactAssessmentSchema = z.object({
  status: z
    .enum(["demonstrated", "partial", "not-demonstrated"])
    .describe(
      "Whether the evidence establishes the material security impact as claimed.",
    ),
  effect: z
    .string()
    .describe(
      "The concrete security effect actually observed, or empty when none was observed.",
    ),
  prerequisites: z
    .array(z.string())
    .describe(
      "Conditions required for the observed effect, including ones supplied by the test setup.",
    ),
});

interface FindingJudgeVerificationDetails {
  impactAssessment?: z.infer<typeof ImpactAssessmentSchema>;
  /** Concrete actions the judge took before deciding */
  verificationSteps?: string[];
  /** Specific observations from tools or provided artifacts */
  toolEvidence?: string[];
  /** Whether the judge independently reran or otherwise reproduced the POC */
  reproducedPoc?: boolean;
  /** Whether public web research influenced the decision */
  webResearchUsed?: boolean;
  /** Known gaps in verification */
  limitations?: string[];
}

export interface NormalizedFindingJudgeResult
  extends FindingJudgeVerificationDetails {
  /** Whether the claim was observed, observed to be false, or could not be settled */
  decision: VerificationDecision;
  /** A verbatim excerpt of verifier tool output behind a confirmed or contradicted decision */
  observation?: string;
  /** The recorded tool calls that settle a confirmed or contradicted decision */
  evidenceIds?: string[];
  /** Why verification could not settle the claim; set only when inconclusive */
  unavailableReason?: VerificationUnavailableReason;
  /** Classification of the finding */
  findingType: FindingType;
  /** Confidence in the judgment (0.0-1.0) */
  confidence: number;
  /** Explanation of the judgment */
  reasoning: string;
  /** Specific concerns identified (empty for a confirmed high-confidence vulnerability) */
  concerns: string[];
  /** Present when the judge fell back due to an error — contains diagnostics */
  error?: {
    message: string;
    type: string;
    model: string;
    stack?: string;
  };
}

export interface FindingJudgeResult
  extends Omit<
    NormalizedFindingJudgeResult,
    "decision" | "unavailableReason" | "valid"
  > {
  decision?: VerificationDecision;
  /** @deprecated The "none" sentinel will be removed once Console moves to the typed decision. */
  unavailableReason?: VerificationUnavailableReason | "none";
  /** @deprecated Remove once Console moves to the typed decision. */
  valid: boolean;
}

/** Reasons the judge itself can report; the caller sets timeouts, outages and failed grounding. */
export const JUDGE_REPORTED_UNAVAILABLE_REASONS = [
  "authentication-lost",
  "control-absent",
  "target-unreachable",
  "tooling-failed",
] as const satisfies readonly VerificationUnavailableReason[];

export const FindingJudgeOutputSchema = z.object({
  decision: z
    .enum(VERIFICATION_DECISIONS)
    .describe(
      "confirmed: your own tool output shows the claimed behavior. contradicted: your own tool output shows the claim is false. inconclusive: you could not observe either way.",
    ),
  observation: z
    .string()
    .describe(
      "For confirmed or contradicted: a verbatim excerpt, at least one full line, copied from output one of your tool calls returned. Empty when inconclusive.",
    ),
  evidenceIds: z
    .array(z.string())
    .describe(
      `For confirmed or contradicted: the toolCallId of each of your own tool calls whose output contains observation, as shown in that call's result. Empty when inconclusive.`,
    ),
  unavailableReason: z
    .enum([...JUDGE_REPORTED_UNAVAILABLE_REASONS, "none"])
    .describe(
      "For inconclusive: authentication-lost (the session or credentials stopped working), control-absent (no second identity, baseline or unpatched/patched comparison to tell the claim apart), target-unreachable, or tooling-failed. 'none' otherwise.",
    ),
  valid: z
    .boolean()
    .describe(
      "Deprecated: true only when decision is confirmed. Kept while Console still reads it.",
    ),
  findingType: z
    .enum(FINDING_TYPES)
    .describe(
      "Classification: 'vulnerability' for genuine security issues, 'informational' for low-risk observations worth noting, 'expected-behavior' for findings that describe intentional design decisions",
    ),
  confidence: z
    .number()
    .min(0)
    .max(1)
    .describe(
      "Confidence in the judgment, a decimal between 0.0 (no confidence) and 1.0 (certain)",
    ),
  reasoning: z
    .string()
    .describe(
      "Brief explanation of the key tool observations and analysis that led to this judgment",
    ),
  concerns: z
    .array(z.string())
    .describe(
      "Specific concerns identified. Empty array only for a confirmed high-confidence vulnerability.",
    ),
  verificationSteps: z
    .array(z.string())
    .describe("Concrete verification actions performed before deciding."),
  toolEvidence: z
    .array(z.string())
    .describe("Specific observations from tool output or provided artifacts."),
  reproducedPoc: z
    .boolean()
    .describe("Whether the judge reran or independently reproduced the POC."),
  impactAssessment: ImpactAssessmentSchema,
  webResearchUsed: z
    .boolean()
    .describe("Whether web_search/get_page materially informed the judgment."),
  limitations: z
    .array(z.string())
    .describe("Remaining verification gaps or environmental limitations."),
});

export type FindingJudgeAgentOutput = z.infer<typeof FindingJudgeOutputSchema>;
