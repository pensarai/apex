import {
  settlingEvidence,
  VERIFICATION_UNAVAILABLE_REASONS,
  type VerificationDecision,
  type VerificationUnavailableReason,
  type VerifierToolRecord,
} from "../../findings/verification";
import type { SessionInfo } from "../../session";
import type { NormalizedFindingJudgeResult } from "./types";

/** A judge answer as the model gave it, as grounded, or as journaled before the decision contract (legacy `valid` only). */
export type JudgeAnswer = Omit<
  NormalizedFindingJudgeResult,
  "decision" | "observation" | "evidenceIds" | "unavailableReason" | "error"
> & {
  decision?: VerificationDecision;
  observation?: string;
  evidenceIds?: string[];
  unavailableReason?: string;
  valid?: boolean;
};

function unavailableReason(
  value: string | undefined,
): VerificationUnavailableReason {
  return (
    VERIFICATION_UNAVAILABLE_REASONS.find((reason) => reason === value) ??
    "tooling-failed"
  );
}

export function normalizeJudgeResult(
  result: JudgeAnswer,
): NormalizedFindingJudgeResult {
  const decision =
    result.decision ?? (result.valid ? "confirmed" : "contradicted");
  const observation = result.observation?.trim();
  return {
    decision,
    ...(decision !== "inconclusive" && observation ? { observation } : {}),
    ...(decision !== "inconclusive" && result.evidenceIds?.length
      ? { evidenceIds: result.evidenceIds }
      : {}),
    ...(decision === "inconclusive"
      ? { unavailableReason: unavailableReason(result.unavailableReason) }
      : {}),
    findingType: result.findingType,
    confidence: result.confidence,
    reasoning: result.reasoning,
    concerns: result.concerns,
    verificationSteps: result.verificationSteps,
    toolEvidence: result.toolEvidence,
    reproducedPoc: result.reproducedPoc,
    impactAssessment: result.impactAssessment,
    webResearchUsed: result.webResearchUsed,
    limitations: result.limitations,
  };
}

/**
 * Settles a decision only on what the verifier observed itself. A confirmation
 * or contradiction that cites none of its own recorded tool calls returning the
 * observation becomes inconclusive, so a restated claim cannot decide itself.
 */
export function groundJudgeDecision(
  result: NormalizedFindingJudgeResult,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
  pocPath?: string,
  session?: SessionInfo,
): NormalizedFindingJudgeResult {
  if (result.decision === "inconclusive") return result;
  const settledBy = settlingEvidence(
    result.decision,
    result.observation ?? "",
    result.evidenceIds ?? [],
    records,
    submittedArtifacts,
    pocPath,
    session,
  );
  if (settledBy.length > 0) return { ...result, evidenceIds: settledBy };
  const { observation: _ungrounded, evidenceIds: _uncited, ...rest } = result;
  return {
    ...rest,
    decision: "inconclusive",
    unavailableReason: "observation-not-independent",
    limitations: [
      ...(result.limitations ?? []),
      `The judge decided ${result.decision}, but none of its cited tool calls returned its observation, so the decision was not independent.`,
    ],
  };
}
