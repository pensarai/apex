import type { StepResult, ToolSet } from "ai";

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

/** One tool call the verifier itself made: what it sent and what came back. */
export interface VerifierToolRecord {
  input: unknown;
  output: unknown;
}

export const MIN_OBSERVATION_CHARS = 12;

export function verifierToolRecords(
  step: Pick<StepResult<ToolSet>, "toolResults">,
): VerifierToolRecord[] {
  return step.toolResults.map((result) => ({
    input: result.input,
    output: result.output,
  }));
}

function normalize(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

/** Key names and JSON punctuation identify no response, so a quote that only serialized JSON matches is measured by its values. */
function identifyingLength(quote: string): number {
  return quote.replace(/"[^"]*"\s*:/g, "").replace(/[{}[\]",:\s]/g, "").length;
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

/** The text forms a verifier sees: string leaves, plus serialized JSON with its keys. */
function renderings(value: unknown, withKeys: boolean): string[] {
  const forms = [textLeaves(value).join("\n")];
  if (withKeys && value && typeof value === "object") {
    forms.push(JSON.stringify(value), JSON.stringify(value, null, 2));
  }
  return forms.map(normalize);
}

function appearsIn(quote: string, values: unknown[]): boolean {
  const withKeys = identifyingLength(quote) >= MIN_OBSERVATION_CHARS;
  return values.some((value) =>
    renderings(value, withKeys).some((form) => form.includes(quote)),
  );
}

/**
 * Whether `observation` is a verbatim excerpt of what a verifier tool returned.
 * Text the verifier sent, or text the submitted PoC could print by itself, is
 * the claim restated, so it cannot confirm the claim.
 */
export function isIndependentObservation(
  observation: string,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
): boolean {
  const quote = normalize(observation);
  if (quote.length < MIN_OBSERVATION_CHARS) return false;
  if (appearsIn(quote, [...submittedArtifacts])) return false;
  if (
    appearsIn(
      quote,
      records.map((record) => record.input),
    )
  )
    return false;
  return appearsIn(
    quote,
    records.map((record) => record.output),
  );
}

/**
 * Whether `observation` is grounded evidence against the claim: returned by a
 * verifier tool, or quoted from the submitted PoC (a script that prints its own
 * evidence contradicts itself), and never text only the verifier wrote.
 */
export function isGroundedContradiction(
  observation: string,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
): boolean {
  const quote = normalize(observation);
  if (quote.length < MIN_OBSERVATION_CHARS) return false;
  if (appearsIn(quote, [...submittedArtifacts])) return true;
  if (
    appearsIn(
      quote,
      records.map((record) => record.input),
    )
  )
    return false;
  return appearsIn(
    quote,
    records.map((record) => record.output),
  );
}
