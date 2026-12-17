import type { StepResult, ToolSet } from "ai";
import { RESPONSE_TOOL_NAME } from "../tools/response";

export const VERIFICATION_DECISIONS = [
  "confirmed",
  "contradicted",
  "inconclusive",
] as const;

export type VerificationDecision = (typeof VERIFICATION_DECISIONS)[number];

/** Why a verifier could not settle a claim. A contradiction is never one of these. */
export const VERIFICATION_UNAVAILABLE_REASONS = [
  "judge-timeout",
  "judge-unavailable",
  "authentication-lost",
  "control-absent",
  "target-unreachable",
  "tooling-failed",
  "observation-not-independent",
] as const;

export type VerificationUnavailableReason =
  (typeof VERIFICATION_UNAVAILABLE_REASONS)[number];

/** One tool call the verifier itself made: its ID, what it sent and what came back. */
export interface VerifierToolRecord {
  toolCallId: string;
  input: unknown;
  output: unknown;
}

export const MIN_OBSERVATION_CHARS = 12;

export function verifierToolRecords(
  step: Pick<StepResult<ToolSet>, "toolResults">,
): VerifierToolRecord[] {
  // The verifier's own answer (accepted or rejected) restates its claim; it is never evidence.
  return step.toolResults
    .filter((result) => result.toolName !== RESPONSE_TOOL_NAME)
    .map((result) => ({
      toolCallId: result.toolCallId,
      input: result.input,
      output: result.output,
    }));
}

function normalize(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

function textLeaves(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (typeof value === "number" || typeof value === "boolean")
    out.push(String(value));
  else if (Array.isArray(value))
    for (const item of value) textLeaves(item, out);
  else if (value && typeof value === "object")
    for (const item of Object.values(value)) textLeaves(item, out);
  return out;
}

function appearsIn(quote: string, values: unknown[]): boolean {
  return values.some((value) =>
    normalize(textLeaves(value).join("\n")).includes(quote),
  );
}

/** The evidence ID a contradiction cites when the submitted PoC prints its own evidence. */
export const SUBMITTED_POC_EVIDENCE_ID = "submitted-poc";

/**
 * The cited evidence that settles a decision: the verifier's own recorded tool
 * calls whose output, and not their input, contains `observation`. A confirmation
 * never rests on text the submitted PoC prints by itself; a contradiction may
 * cite the submitted PoC, since a script that prints its own evidence refutes itself.
 */
export function settlingEvidence(
  decision: "confirmed" | "contradicted",
  observation: string,
  evidenceIds: readonly string[],
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
): string[] {
  const quote = normalize(observation);
  if (quote.length < MIN_OBSERVATION_CHARS) return [];
  const printedByPoc = appearsIn(quote, [...submittedArtifacts]);
  if (decision === "confirmed" && printedByPoc) return [];
  return evidenceIds.filter((id) => {
    if (id === SUBMITTED_POC_EVIDENCE_ID)
      return decision === "contradicted" && printedByPoc;
    const record = records.find((candidate) => candidate.toolCallId === id);
    return (
      record !== undefined &&
      !appearsIn(quote, [record.input]) &&
      appearsIn(quote, [record.output])
    );
  });
}
