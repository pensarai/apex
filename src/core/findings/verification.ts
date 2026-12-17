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

/** One tool call the verifier itself made: what it sent and what came back. */
export interface VerifierToolRecord {
  toolName: string;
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
      toolName: result.toolName,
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

function observationOutput(record: VerifierToolRecord): unknown {
  if (record.toolName !== "http_request") return record.output;
  const response = record.output as { status?: unknown; body?: unknown } | null;
  return [response?.status, response?.body];
}

function isIndependentSource(
  record: VerifierToolRecord,
  pocPath?: string,
): boolean {
  if (
    record.toolName === "http_request" ||
    record.toolName.startsWith("browser_")
  )
    return true;
  if (record.toolName !== "execute_command") return false;
  const command = (record.input as { command?: unknown } | null)?.command;
  if (typeof command !== "string") return false;
  const path = pocPath?.split(/[/\\]/).pop();
  return (
    (!path || !command.includes(path)) &&
    !/(?:\bpocs|\bfindings)[/\\]|\.output\.json\b/i.test(command)
  );
}

/**
 * Checks that the verifier observed the quote independently. This is necessary
 * for confirmation, but does not establish that the quote supports the claim.
 */
export function isIndependentObservation(
  observation: string,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
  pocPath?: string,
): boolean {
  const quote = normalize(observation);
  if (quote.length < MIN_OBSERVATION_CHARS) return false;
  if (
    appearsIn(
      quote,
      submittedArtifacts.flatMap((artifact) => artifact.split(/\r?\n/)),
    )
  )
    return false;
  if (
    appearsIn(
      quote,
      records.map((record) => record.input),
    )
  )
    return false;
  return appearsIn(
    quote,
    records
      .filter((record) => isIndependentSource(record, pocPath))
      .map(observationOutput),
  );
}

/**
 * Whether `observation` was returned by a verifier tool, rather than merely
 * appearing in the submitted PoC or the verifier's own input.
 */
export function isGroundedContradiction(
  observation: string,
  records: readonly VerifierToolRecord[],
): boolean {
  const quote = normalize(observation);
  if (quote.length < MIN_OBSERVATION_CHARS) return false;
  if (
    appearsIn(
      quote,
      records.map((record) => record.input),
    )
  )
    return false;
  return appearsIn(quote, records.map(observationOutput));
}
