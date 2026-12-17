import { posix, win32 } from "node:path";
import type { StepResult, ToolSet } from "ai";
import type { SessionInfo } from "../session";
import { sandboxArtifactsRoot } from "../tools/backends/resolve";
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
  if (record.toolName === "read_file") {
    const result = record.output as {
      success?: boolean;
      content?: unknown;
    } | null;
    return result?.success ? result.content : undefined;
  }
  if (record.toolName === "grep") {
    const result = record.output as {
      success?: boolean;
      output?: unknown;
    } | null;
    return result?.success ? result.output : undefined;
  }
  if (record.toolName !== "http_request") return record.output;
  const response = record.output as { status?: unknown; body?: unknown } | null;
  return [response?.status, response?.body];
}

const TRANSPORT_HEADERS = new Set([
  "content-type",
  "content-length",
  "date",
  "connection",
  "transfer-encoding",
  "keep-alive",
]);

function matchesObservation(
  record: VerifierToolRecord,
  observation: string,
  quote: string,
): boolean {
  if (
    quote.length >= MIN_OBSERVATION_CHARS &&
    appearsIn(quote, [observationOutput(record)])
  )
    return true;
  if (record.toolName !== "http_request") return false;
  const header = /^([^:\s]+): ([^\r\n]*)$/u.exec(observation);
  if (!header || header[0] !== observation) return false;
  const name = header[1].toLowerCase();
  if (TRANSPORT_HEADERS.has(name)) return false;
  const response = record.output as { headers?: Record<string, string> } | null;
  return Object.entries(response?.headers ?? {}).some(
    ([key, value]) => key.toLowerCase() === name && value === header[2],
  );
}

function sessionPaths(session: SessionInfo | undefined, command: boolean) {
  const root = session?.rootPath;
  const cwd =
    (!command && session?.config?.remoteFileWorkspaceRoot) ||
    session?.config?.agentCwd ||
    root;
  const api =
    root && win32.isAbsolute(root) && !posix.isAbsolute(root) ? win32 : posix;
  const roots = session
    ? [session.rootPath, sandboxArtifactsRoot(session)]
    : [];
  const within = (path: string, directory: string) => {
    const relative = api.relative(directory, path);
    return (
      relative !== ".." &&
      !relative.startsWith(`..${api.sep}`) &&
      !api.isAbsolute(relative)
    );
  };
  return {
    isArtifact(path: string) {
      if (
        /^tool-output:|(?:^|[/\\])(?:pocs|findings)[/\\]|\.output\.json$/i.test(
          path,
        )
      )
        return true;
      const resolved = cwd ? api.resolve(cwd, path) : api.normalize(path);
      return roots.some((directory) => within(resolved, directory));
    },
    canContainArtifacts(path: string) {
      const resolved = cwd ? api.resolve(cwd, path) : api.normalize(path);
      return roots.some((directory) => within(directory, resolved));
    },
  };
}

function isDirectTargetObservation(record: VerifierToolRecord): boolean {
  return (
    record.toolName === "http_request" || record.toolName.startsWith("browser_")
  );
}

function isIndependentSource(
  record: VerifierToolRecord,
  pocPath?: string,
  session?: SessionInfo,
  quote?: string,
): boolean {
  if (isDirectTargetObservation(record)) return true;
  const paths = sessionPaths(session, record.toolName === "execute_command");
  if (record.toolName === "read_file") {
    const path = (record.input as { path?: unknown } | null)?.path;
    const reportedPath = (record.output as { path?: unknown } | null)?.path;
    return (
      typeof path === "string" &&
      !paths.isArtifact(path) &&
      !(typeof reportedPath === "string" && paths.isArtifact(reportedPath))
    );
  }
  if (record.toolName === "grep") {
    const directory =
      (record.input as { directory?: string } | null)?.directory ?? ".";
    if (paths.isArtifact(directory)) return false;
    const output = observationOutput(record);
    if (typeof output !== "string") return false;
    return output.split(/\r?\n/).some((line) => {
      if (!quote || !normalize(line).includes(quote)) return false;
      if (!paths.canContainArtifacts(directory)) return true;
      const match = /^((?:[a-z]:)?[^:]+):(.+)$/i.exec(line);
      return (
        !!match &&
        /[/\\]/.test(match[1]) &&
        !paths.isArtifact(match[1]) &&
        normalize(match[2]).includes(quote)
      );
    });
  }
  if (record.toolName !== "execute_command") return false;
  const command = (record.input as { command?: unknown } | null)?.command;
  if (typeof command !== "string") return false;
  const path = pocPath?.split(/[/\\]/).pop();
  return (
    (!path || !command.includes(path)) &&
    !/(?:\bpocs|\bfindings)[/\\]|\.output\.json\b/i.test(command) &&
    !(command.match(/"[^"]*"|'[^']*'|[^\s;|&<>"']+/g) ?? []).some(
      (word, index) => {
        const operand = word
          .replace(/^(['"])(.*)\1$/, "$2")
          .replace(/^[\w-]+=/, "");
        return (
          (/[/\\]/.test(operand) || (index > 0 && /\.[\w-]+$/.test(operand))) &&
          !/^-|^[a-z]+:\/\//i.test(operand) &&
          paths.isArtifact(operand)
        );
      },
    )
  );
}

/**
 * Checks that the verifier observed the quote independently. HTTP observations
 * come from status, body, or one exact non-transport header line. Grounding is
 * necessary, but does not establish that the quote supports the claim.
 */
export function isIndependentObservation(
  observation: string,
  records: readonly VerifierToolRecord[],
  submittedArtifacts: readonly string[],
  pocPath?: string,
  session?: SessionInfo,
): boolean {
  const quote = normalize(observation);
  if (!quote) return false;
  const matchesSubmittedEvidence = appearsIn(
    quote,
    submittedArtifacts.flatMap((artifact) => artifact.split(/\r?\n/)),
  );
  if (
    appearsIn(
      quote,
      records.map((record) => record.input),
    )
  )
    return false;
  return records.some(
    (record) =>
      (!matchesSubmittedEvidence || isDirectTargetObservation(record)) &&
      isIndependentSource(record, pocPath, session, quote) &&
      matchesObservation(record, observation, quote),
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
  if (!quote) return false;
  if (
    appearsIn(
      quote,
      records.map((record) => record.input),
    )
  )
    return false;
  return records.some((record) =>
    matchesObservation(record, observation, quote),
  );
}
