import {
  isGroundedContradiction,
  isIndependentObservation,
  VERIFICATION_UNAVAILABLE_REASONS,
  type VerificationDecision,
  type VerificationUnavailableReason,
  type VerifierToolRecord,
} from "../../findings/verification";
import type { SessionInfo } from "../../session";
import type { NormalizedFindingJudgeResult } from "./types";

/** A judge answer as the model gave it, as grounded, or as journaled before decisions existed. */
export type JudgeAnswer = Omit<
  NormalizedFindingJudgeResult,
  "decision" | "observation" | "unavailableReason" | "error"
> & {
  decision?: VerificationDecision;
  observation?: string;
  unavailableReason?: string;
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
    ...(decision === "inconclusive"
      ? { unavailableReason: unavailableReason(result.unavailableReason) }
      : {}),
    valid: result.valid && decision === "confirmed",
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
 * or contradiction whose cited observation the verifier's own tools never
 * returned becomes inconclusive, so a restated claim cannot decide itself.
 */
export function groundJudgeDecision(
  result: NormalizedFindingJudgeResult,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
  pocPath?: string,
  session?: SessionInfo,
): NormalizedFindingJudgeResult {
  const observation = result.observation ?? "";
  const grounded =
    result.decision === "inconclusive" ||
    (result.decision === "confirmed"
      ? isIndependentObservation(
          observation,
          records,
          submittedArtifacts,
          pocPath,
          session,
        )
      : isGroundedContradiction(observation, records));
  if (grounded) return result;
  const { observation: _ungrounded, ...rest } = result;
  return {
    ...rest,
    decision: "inconclusive",
    unavailableReason: "observation-not-independent",
    valid: false,
    limitations: [
      ...(result.limitations ?? []),
      `The judge decided ${result.decision}, but its cited observation is not in output its own tools returned, so the decision was not independent.`,
    ],
  };
}
