import { createHash, randomUUID } from "node:crypto";
import path, { join, posix, win32 } from "node:path";
import { tool } from "ai";
import { z } from "zod";
import { AttackPathSchema } from "../../lib/attack-path/types";
import {
  type CVSSScorerInput,
  type CVSSScorerResult,
  scoreFindingWithCVSS,
} from "../../lib/cvss/scorer";
import { hasCanonicalName } from "../../lib/cwe/types";
import type { EvidenceFileEntry } from "../../lib/evidence/types";
import { getModelSettings } from "../ai";
import {
  createJudgeFailureResult,
  type FindingJudgeInput,
  type NormalizedFindingJudgeResult as FindingJudgeResult,
  judgeResultAtDeadline,
  normalizeJudgeResult,
} from "../findings/judge";
import type { DuplicateCheckResult } from "../findings/registry";
import type {
  VerificationDecision,
  VerificationUnavailableReason,
} from "../findings/verification";
import {
  type ChildDeadlineResult,
  isChildDeadlineResult,
} from "../harness/agentSpawn";
import { inheritRuntime } from "../harness/inheritRuntime";
import type { Finding } from "../harness/types";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";
import { collectCommand } from "./backends/collectCommand";
import {
  appendArtifactSummary,
  confirmArtifactAbsence,
  resolveArtifactFs,
  resolveBackends,
  resolveScriptRunner,
  sandboxArtifactsRoot,
} from "./backends/resolve";
import type { WriteOpts, WriteResult } from "./backends/types";
import {
  assertCommandActionAllowed,
  DestructiveActionError,
} from "./destructiveGuard";
import { redactSecretValues } from "./executeCommand";
import {
  buildHttpPocScript,
  HttpPocError,
  httpPocRequestSchema,
} from "./httpPoc";
import { PerCommandShell } from "./perCommandShell";
import { BROWSER_COOKIE_ENV, readPocBrowserSession } from "./pocBrowserSession";
import {
  assertCommandInScope,
  assertFindingEndpointInScope,
  ScopeViolationError,
} from "./scopeGuard";
import {
  checkScriptSyntax,
  SCRIPT_SYNTAX_CHECK_MAX_BYTES,
  type ScriptSyntaxResult,
} from "./scriptSyntaxCheck";
import type { ToolContext } from "./types";

const log = scopedLogger(() => createLogger("document-finding"));

const CANDIDATE_ID_PATTERN = /^[a-f0-9]{16}$/;

export const documentVulnerabilityInputSchema = z.object({
  background: z
    .boolean()
    .nullish()
    .describe(
      "Run validation as a managed background job. Defaults to true in local unrecorded sessions: returns a jobId immediately and delivers the final verdict automatically. Set false to wait synchronously.",
    ),
  title: z
    .string()
    .describe(
      'Finding title in plain English: what an attacker can do and where, e.g. "Any signed-in user can read other workspaces\' notes". No CWE numbers or bare acronyms.',
    ),
  description: z.string().describe("Detailed description of the finding"),
  impact: z.string().describe("Potential impact if exploited"),
  evidence: z.string().describe("Evidence/proof of the vulnerability"),
  materiality: z
    .object({
      exploitPath: z
        .string()
        .describe("Concrete exploit path confirmed by the POC"),
      securityImpact: z
        .string()
        .describe("Material security impact if the exploit succeeds"),
      affectedAssetOrAbusePath: z
        .string()
        .describe(
          "The non-public asset, privileged action, state change, denial of service, account takeover, or other abuse path affected",
        ),
      falsePositiveRationale: z
        .string()
        .describe(
          "Why common false-positive traps do not apply (public endpoint, local/demo context, generic errors, best-practice-only gaps, public identifiers, missing non-sensitive controls)",
        ),
    })
    .describe(
      "Materiality checklist proving this is more than a low-signal observation",
    ),
  endpoint: z.string().describe("The affected endpoint or URL"),
  remediation: z.string().describe("Steps to fix the issue"),
  references: z.string().optional().describe("CVE, CWE, or related references"),
  vulnerabilityClass: z
    .string()
    .optional()
    .describe(
      "The class of vulnerability (e.g., sqli, xss, command-injection, idor, ssrf, path-traversal, crypto, cve, hardcoded-credentials, information-disclosure, missing-authentication)",
    ),
  toolCallDescription: z
    .string()
    .describe(
      "A concise, human-readable description of what this tool call is doing (e.g., 'Documenting SQL injection finding')",
    ),
  pocName: z.string().describe("Short descriptive name for the POC"),
  pocType: z
    .enum(["bash", "python", "javascript", "http"])
    .describe(
      'Script language, or "http" to give the POC as pocRequests instead of a script',
    ),
  pocContent: z
    .string()
    .optional()
    .describe('The full POC script content. Required unless pocType is "http"'),
  pocRequests: z
    .array(httpPocRequestSchema)
    .optional()
    .describe(
      'The POC as HTTP requests, run in order. Required when pocType is "http". Use it when a request sends a URL as data (SSRF, open redirect, webhook): only each request\'s url is checked as a target',
    ),
  pocDescription: z.string().describe("What this POC demonstrates"),
  generatedExecutableArtifacts: z
    .array(
      z.object({
        path: z
          .string()
          .min(1)
          .describe(
            "Path of an executable artifact this POC emits and runs. Relative paths resolve from the POC's execution working directory (where the POC runs) and the resolved path must stay inside your file workspace; absolute paths must land inside it",
          ),
        language: z
          .enum(["bash", "python", "javascript"])
          .describe("Native language of the emitted executable"),
      }),
    )
    .max(8)
    .optional()
    .describe(
      "Opt-in declaration of executable files this POC generates and executes (max 8). Each is syntax-checked with its own runtime against the bytes the POC actually emitted, after the run and before judging. Declare only executables the POC runs — never data files.",
    ),
  attackPath: AttackPathSchema.optional().describe(
    "Required ordered member-to-member hop chain when the finding spans multiple System members; do not leave this chain only in narrative fields",
  ),
  targetId: z
    .string()
    .min(1)
    .optional()
    .describe(
      "Exact targetId of the selected assessment target that owns the affected component. Set it whenever the assessment lists targetIds or the lead assigned one; targets can share a URL, so the endpoint alone does not identify the owner",
    ),
  credentialIds: z
    .array(z.string().min(1))
    .describe(
      "IDs from Available Credentials for every identity the successful POC authenticated as; [] when the proof was unauthenticated. Do not guess IDs and do not list credentials the POC did not use.",
    ),
  candidateId: z
    .string()
    .regex(CANDIDATE_ID_PATTERN)
    .optional()
    .describe(
      "The candidateId an earlier call returned when verification was inconclusive. Set it to settle that same claim instead of filing a new one",
    ),
  useBrowserSession: z
    .boolean()
    .optional()
    .describe(
      `Run the POC with ${BROWSER_COOKIE_ENV} set to the browser session's current Cookie header for the target; never paste cookie values into the POC.`,
    ),
});

export type DocumentVulnerabilityInput = z.infer<
  typeof documentVulnerabilityInputSchema
>;

function formatMateriality(input: DocumentVulnerabilityInput): string {
  return [
    input.evidence,
    "",
    "Materiality:",
    `- Exploit path: ${input.materiality.exploitPath}`,
    `- Security impact: ${input.materiality.securityImpact}`,
    `- Affected asset or abuse path: ${input.materiality.affectedAssetOrAbusePath}`,
    `- False-positive rationale: ${input.materiality.falsePositiveRationale}`,
  ].join("\n");
}

/**
 * Empty `credentialIds` means the POC was unauthenticated. Any non-empty ID
 * must already exist in the session credential manager — never invent one.
 */
function assertKnownCredentialIds(
  credentialIds: string[],
  ctx: ToolContext,
): { ok: true; credentialIds: string[] } | { ok: false; message: string } {
  const unique = [...new Set(credentialIds)];
  if (unique.length === 0) {
    return { ok: true, credentialIds: [] };
  }

  const manager = ctx.credentialManager ?? ctx.session.credentialManager;
  if (!manager) {
    return {
      ok: false,
      message:
        "credentialIds were provided but this session has no credentials. Use [] if the proof was unauthenticated.",
    };
  }

  const unknown = unique.filter((id) => !manager.resolve(id));
  if (unknown.length > 0) {
    return {
      ok: false,
      message: `Unknown credentialIds: ${unknown.join(", ")}. Use IDs from Available Credentials, or [] if the proof was unauthenticated.`,
    };
  }

  return { ok: true, credentialIds: unique };
}

type PocType = "bash" | "python" | "javascript";

/** The input with its POC resolved to the script that runs and is stored. */
type ScriptPocInput = Omit<
  DocumentVulnerabilityInput,
  "pocType" | "pocContent"
> & { pocType: PocType; pocContent: string };

/**
 * Check the POC against scope and the destructive-action block, and resolve it
 * to a script. An HTTP POC is checked request by request, like `http_request`,
 * and becomes a generated curl script; a script POC is scanned as a command.
 */
function resolvePocScript(
  input: DocumentVulnerabilityInput,
  ctx: ToolContext,
  pocEnv?: Record<string, string>,
): ScriptPocInput {
  if (input.pocType === "http") {
    return {
      ...input,
      pocType: "bash",
      pocContent: buildHttpPocScript(input.pocRequests, ctx, pocEnv),
    };
  }
  if (input.pocContent === undefined) {
    throw new HttpPocError(
      `pocContent is required when pocType is "${input.pocType}".`,
    );
  }
  assertCommandInScope(input.pocContent, ctx, "poc");
  assertCommandActionAllowed(input.pocContent, ctx);
  return { ...input, pocType: input.pocType, pocContent: input.pocContent };
}

const POC_RUNNERS: Record<PocType, string> = {
  bash: "bash",
  python: "python3",
  javascript: "node",
};

const POC_EXTENSIONS: Record<PocType, string> = {
  bash: ".sh",
  python: ".py",
  javascript: ".js",
};

const EVIDENCE_FILE_THRESHOLD = 20_000;

const POC_PAYLOAD_URL_GUIDANCE =
  ' If that URL is a payload the POC sends to the target (SSRF, open redirect, webhook) rather than a host it requests, use pocType "http" and put the URL in a request body, header or query string in pocRequests. Only each request\'s url is checked as a target.';

const AUTH_FAILURE_PATTERN = /\b(?:401|403)\b|unauthori[sz]ed|forbidden/i;

const POC_BROWSER_SESSION_GUIDANCE = ` The output looks like an authentication failure. If you confirmed this in a browser session, the POC's shell does not have that session: set useBrowserSession to true and send "Cookie: $${BROWSER_COOKIE_ENV}".`;

function isRealSandbox(ctx: ToolContext): boolean {
  return ctx.backends?.sandboxed === true;
}

async function writeArtifact(
  ctx: ToolContext,
  path: string,
  content: string,
  options: WriteOpts,
): Promise<WriteResult> {
  return resolveArtifactFs(ctx).write(path, content, options);
}

/**
 * Writes a call-unique artifact so a durable replay can rewrite it, but never
 * replaces a file at that path that `owns` does not recognise as this call's.
 */
async function writeReplayable(
  ctx: ToolContext,
  path: string,
  content: string,
  owns: (existing: string) => boolean,
  options: Omit<WriteOpts, "mode"> = {},
): Promise<
  WriteResult &
    ({ replayed: true; savedContent: string } | { replayed?: false })
> {
  const fs = resolveArtifactFs(ctx);
  const created = await fs.write(path, content, { ...options, mode: "create" });
  if (created.success) return created;
  const existing = await fs.readRaw(path);
  if (!existing.success || !owns(existing.content)) return created;
  return {
    success: true,
    error: "",
    path,
    replayed: true,
    savedContent: existing.content,
  };
}

function sameFindingReport(existing: string, sessionId: string, title: string) {
  try {
    const parsed = JSON.parse(existing) as {
      sessionId?: string;
      title?: string;
    };
    return parsed.sessionId === sessionId && parsed.title === title;
  } catch {
    return false;
  }
}

function artifactPath(ctx: ToolContext, ...parts: string[]): string {
  return isRealSandbox(ctx) ? posix.join(...parts) : join(...parts);
}

function artifactsRoot(ctx: ToolContext): string {
  return isRealSandbox(ctx)
    ? sandboxArtifactsRoot(ctx.session)
    : ctx.session.rootPath;
}

function pocsRoot(ctx: ToolContext): string {
  return isRealSandbox(ctx)
    ? `${sandboxArtifactsRoot(ctx.session)}/pocs`
    : ctx.session.pocsPath;
}

function findingsRoot(ctx: ToolContext): string {
  return isRealSandbox(ctx)
    ? `${sandboxArtifactsRoot(ctx.session)}/findings`
    : ctx.session.findingsPath;
}

type OwnedArtifact = {
  content: string;
  normalize?: (content: string) => string;
  staged?: typeof resolveArtifactFs;
};

/** Best-effort cleanup through the resolved artifact capability. */
async function deleteArtifact(
  ctx: ToolContext,
  path: string,
  { content, normalize = (value) => value }: OwnedArtifact,
  fs = resolveArtifactFs(ctx),
): Promise<void> {
  try {
    const current = await fs.readRaw(path);
    if (
      !current.success ||
      artifactHash(normalize(current.content)) !==
        artifactHash(normalize(content))
    ) {
      log.warn("Could not verify ownership of finding artifact; keeping it", {
        path,
      });
      return;
    }
    await fs.delete(path, { expected: current.content });
  } catch (error) {
    log.warn("Could not remove uncommitted finding artifact", { path, error });
  }
}

function normalizeArtifactJson(
  content: string,
  stripTimestamp: (value: Record<string, unknown>) => void,
): string {
  try {
    const value: unknown = JSON.parse(content);
    if (!isJsonObject(value)) return content;
    stripTimestamp(value);
    return JSON.stringify(value);
  } catch {
    return content;
  }
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizePocOutput(content: string): string {
  return normalizeArtifactJson(content, (value) => {
    delete value.executedAt;
  });
}

function normalizeFindingJson(content: string): string {
  return normalizeArtifactJson(content, (value) => {
    delete value.timestamp;
    if (isJsonObject(value.pocOutput)) delete value.pocOutput.executedAt;
  });
}

function normalizeFindingMarkdown(content: string): string {
  return content.replace(
    /^\*\*Date:\*\* \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z {2}\n(?=\*\*Session:\*\* )/m,
    "",
  );
}

interface CandidateAttempt {
  at: string;
  writeId?: string;
  decision: VerificationDecision;
  unavailableReason?: VerificationUnavailableReason;
  observation?: string;
  evidenceIds?: string[];
  reasoning: string;
}

/** A claim the judge has not settled for publication, kept so a later verification settles the same claim. */
export interface FindingCandidate {
  candidateId: string;
  status: VerificationDecision;
  target: string;
  targetIdentity?: string;
  title: string;
  endpoint: string;
  vulnerabilityClass?: string;
  pocPath?: string;
  findingId?: string;
  duplicateOf?: string;
  attempts: CandidateAttempt[];
}

function candidateIdFor(
  target: string,
  input: Pick<
    DocumentVulnerabilityInput,
    "endpoint" | "vulnerabilityClass" | "title"
  >,
): string {
  return createHash("sha256")
    .update(
      [
        target,
        input.endpoint.trim(),
        input.vulnerabilityClass?.trim().toLowerCase() ?? "",
        input.title.trim().toLowerCase(),
      ].join("\n"),
    )
    .digest("hex")
    .slice(0, 16);
}

function candidatePath(ctx: ToolContext, candidateId: string): string {
  return artifactPath(
    ctx,
    artifactsRoot(ctx),
    "candidates",
    `${candidateId}.json`,
  );
}

const candidateSourceBytes = new WeakMap<FindingCandidate, string>();

async function readCandidate(
  ctx: ToolContext,
  candidateId: string,
): Promise<FindingCandidate | undefined> {
  const fs = resolveArtifactFs(ctx);
  const path = candidatePath(ctx, candidateId);
  const read = await fs.readRaw(path);
  if (read.success) {
    const candidate = JSON.parse(read.content) as FindingCandidate | null;
    if (candidate?.candidateId !== candidateId) {
      throw new Error(
        "Stored candidate ID does not match the requested record",
      );
    }
    candidateSourceBytes.set(candidate, read.content);
    return candidate;
  }
  if (read.notFound) return undefined;

  const paths = isRealSandbox(ctx) ? posix : win32;
  const root = artifactsRoot(ctx);
  const directories: [string, string][] = [
    [artifactPath(ctx, root, "candidates"), `${candidateId}.json`],
    [root, "candidates"],
  ];
  if (isRealSandbox(ctx))
    directories.push([posix.dirname(root), posix.basename(root)]);
  if (await confirmArtifactAbsence(fs, directories, paths.basename))
    return undefined;
  throw new Error(read.error || "Failed to read candidate record");
}

async function writeCandidate(
  ctx: ToolContext,
  candidate: FindingCandidate,
  knownSecrets: string[],
  previous?: FindingCandidate,
): Promise<void> {
  const path = candidatePath(ctx, candidate.candidateId);
  const expected = previous ? candidateSourceBytes.get(previous) : null;
  if (expected === undefined) {
    throw new Error("Candidate update requires the original record");
  }
  const write = await writeArtifact(
    ctx,
    path,
    JSON.stringify(
      {
        ...candidate,
        target: redactSecretValues(candidate.target, knownSecrets),
        targetIdentity:
          candidate.targetIdentity ?? artifactHash(candidate.target),
        title: redactSecretValues(candidate.title, knownSecrets),
        endpoint: redactSecretValues(candidate.endpoint, knownSecrets),
        ...(candidate.duplicateOf !== undefined && {
          duplicateOf: redactSecretValues(candidate.duplicateOf, knownSecrets),
        }),
        ...(candidate.vulnerabilityClass
          ? {
              vulnerabilityClass: redactSecretValues(
                candidate.vulnerabilityClass,
                knownSecrets,
              ),
            }
          : {}),
        attempts: candidate.attempts.map((attempt) => ({
          ...attempt,
          reasoning: redactSecretValues(attempt.reasoning, knownSecrets),
          ...(attempt.observation
            ? {
                observation: redactSecretValues(
                  attempt.observation,
                  knownSecrets,
                ),
              }
            : {}),
        })),
      },
      null,
      2,
    ),
    { mode: previous ? "overwrite" : "create", expected },
  );
  if (!write.success) throw new Error(write.error || `Failed to write ${path}`);
}

function artifactHash(content: string): string {
  return createHash("sha256").update(content).digest("hex");
}

function candidateAttempt(
  judge: FindingJudgeResult,
  writeId: string,
): CandidateAttempt {
  return {
    at: new Date().toISOString(),
    writeId,
    decision: judge.decision,
    ...(judge.unavailableReason
      ? { unavailableReason: judge.unavailableReason }
      : {}),
    ...(judge.observation ? { observation: judge.observation } : {}),
    ...(judge.evidenceIds ? { evidenceIds: judge.evidenceIds } : {}),
    reasoning: judge.reasoning,
  };
}

const summaryUpdates = new Map<string, Promise<void>>();

async function updateSummary(
  path: string,
  update: () => Promise<void>,
): Promise<void> {
  const previous = summaryUpdates.get(path) ?? Promise.resolve();
  let release = () => {};
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  summaryUpdates.set(path, pending);
  await previous;
  try {
    await update();
  } finally {
    release();
    if (summaryUpdates.get(path) === pending) summaryUpdates.delete(path);
  }
}

type FindingSummaryReport = Pick<Finding, "title" | "severity"> & {
  sessionId: string;
  target?: string;
  cwes?: { id: string }[];
  cvss: { scored: boolean; score: number };
};

async function reconcileFindingSummary(
  ctx: ToolContext,
  report: FindingSummaryReport,
  mdFilename: string,
): Promise<void> {
  const summaryPath = artifactPath(
    ctx,
    artifactsRoot(ctx),
    "findings-summary.md",
  );
  const cweTag = report.cwes?.length
    ? ` (${report.cwes.map((c) => c.id).join(", ")})`
    : "";
  const cvssTag = report.cvss.scored
    ? `(CVSS ${report.cvss.score})`
    : "(estimated)";
  const summaryEntry = `- [${report.severity}] ${cvssTag}${cweTag} ${report.title} - \`findings/${mdFilename}\`\n`;

  await updateSummary(summaryPath, async () => {
    const header = `# Findings Summary\n\n**Target:** ${report.target}  \n**Session:** ${report.sessionId}\n\n## All Findings\n\n`;
    const summaryWrite = await appendArtifactSummary(
      ctx,
      summaryPath,
      header,
      summaryEntry,
      `findings/${mdFilename}`,
    );
    if (!summaryWrite.success) {
      log.warn("Failed to update findings-summary.md", {
        error: summaryWrite.error,
        sessionId: report.sessionId,
      });
    }
  });
}

const FALLBACK_CVSS: CVSSScorerResult = {
  score: 5.0,
  severity: "MEDIUM",
  vectorString:
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
  metrics: {
    AV: "N",
    AC: "L",
    AT: "N",
    PR: "N",
    UI: "N",
    VC: "L",
    VI: "L",
    VA: "N",
    SC: "N",
    SI: "N",
    SA: "N",
    E: "A",
  },
  scoreType: "CVSS-BT",
  reasoning: "CVSS scoring unavailable — using conservative MEDIUM default.",
  cwes: [],
};

function slugify(str: string, maxLen: number): string {
  return str
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .substring(0, maxLen);
}

export function documentVulnerability(ctx: ToolContext) {
  return tool({
    description: `File a vulnerability you have exploited. Not for observations, informational notes, test limitations or issues you could not exploit; put those in your final response.

Pass the POC inline (pocContent, or pocRequests for pocType "http"); do not write the POC file yourself first. The tool runs it, has an independent judge check that it proves the claim, scores severity with CVSS 4.0, de-duplicates and saves. If the POC fails or the judge rejects it, you get the reason: fix it and call again. If the judge could not settle the claim (verificationInconclusive), it is kept as an unverified candidate, not a finding: fix the stated cause and call again with its candidateId.

- The POC exits 0 only when the exploit worked, non-zero otherwise, and prints the evidence to stdout.
- Bash POCs must also run on macOS and BusyBox: stay POSIX (no grep -P, bc or GNU-only flags).
- If the POC sends a URL as data (SSRF, open redirect, webhook), use pocType "http": every URL in a script counts as a host it contacts.
- If you confirmed the issue in a signed-in browser (SSO, MFA), set useBrowserSession and send "Cookie: $${BROWSER_COOKIE_ENV}" rather than scripting the login or pasting a cookie that may have rotated.
- If the POC writes and runs other executables, list them in generatedExecutableArtifacts.
- Set attackPath for findings that span several System members, and targetId when the assessment lists targets.

In local unrecorded sessions this runs in the background: the jobId is a receipt, not a confirmed finding. Do not poll; the verdict arrives by itself, and you must have it before your final response. Set background=false to wait.`,
    inputSchema: documentVulnerabilityInputSchema,
    execute: async (input, { toolCallId }) => {
      if (
        input.background === true &&
        (!ctx.backgroundJobs || ctx.sandbox || ctx.backends)
      )
        return {
          success: false,
          error:
            "Background vulnerability validation is available only in local, unrecorded sessions.",
        };
      if (
        input.background === false ||
        !ctx.backgroundJobs ||
        ctx.sandbox ||
        ctx.backends
      )
        return runDocumentVulnerability(ctx, input, toolCallId);
      try {
        return ctx.backgroundJobs.startTool(
          "document_vulnerability",
          input.useBrowserSession
            ? "Document finding"
            : redactSecretValues(input.title, ctx.secretValues),
          async (signal, jobId, output) => {
            const shell = new PerCommandShell({
              cwd: ctx.agentCwd,
              env: ctx.environmentVariables,
            });
            const abortSignal = ctx.abortSignal
              ? AbortSignal.any([signal, ctx.abortSignal])
              : signal;
            const redacted = await runDocumentVulnerability(
              { ...ctx, commandShell: shell, abortSignal },
              input,
              toolCallId,
              output,
              jobId,
            ).finally(() => shell.dispose());
            if (
              !abortSignal.aborted &&
              redacted.success &&
              "finding" in redacted &&
              redacted.finding?.judge.findingType === "vulnerability"
            ) {
              // Background notifications are model context and can omit the full finding.
              try {
                ctx.eventBus?.emit("background-finding-documented", {
                  toolCallId,
                  output: {
                    success: true,
                    finding: redacted.finding,
                    filepath: redacted.filepath,
                  },
                });
              } catch (error: unknown) {
                log.error("Documented finding subscriber failed", {
                  error: error instanceof Error ? error.message : String(error),
                  sessionId: ctx.session.id,
                  toolCallId,
                });
              }
            }
            return redacted;
          },
        );
      } catch (error) {
        return {
          success: false,
          error: error instanceof Error ? error.message : String(error),
        };
      }
    },
  });
}

const RESULT_TEXT_FIELDS = new Set([
  "applicationName",
  "candidateUpdateWarning",
  "concerns",
  "description",
  "detail",
  "effect",
  "endpoint",
  "error",
  "evidence",
  "host",
  "impact",
  "judgeConcerns",
  "judgeObservation",
  "judgeReasoning",
  "limitations",
  "matchedFinding",
  "message",
  "name",
  "notes",
  "observation",
  "path",
  "prerequisites",
  "reason",
  "reasoning",
  "references",
  "relationshipType",
  "remediation",
  "stderr",
  "stdout",
  "target",
  "title",
  "toolEvidence",
  "verificationSteps",
  "vulnerabilityClass",
]);

function redactDocumentResult<T>(result: T, secrets?: string[]): T {
  if (!secrets?.length) return result;
  return JSON.parse(
    JSON.stringify(result, (key, value) => {
      if (!RESULT_TEXT_FIELDS.has(key)) return value;
      if (typeof value === "string") return redactSecretValues(value, secrets);
      if (Array.isArray(value))
        return value.map((item) =>
          typeof item === "string" ? redactSecretValues(item, secrets) : item,
        );
      return value;
    }),
  ) as T;
}

async function runDocumentVulnerability(
  ctx: ToolContext,
  input: DocumentVulnerabilityInput,
  toolCallId: string,
  onProgress?: (message: string) => void,
  jobId?: string,
) {
  const knownSecrets = [...(ctx.secretValues ?? [])];
  const result = await documentFindingWithSecrets(
    ctx,
    input,
    toolCallId,
    knownSecrets,
    onProgress,
    jobId,
  );
  return redactDocumentResult(result, knownSecrets);
}

async function documentFindingWithSecrets(
  ctx: ToolContext,
  input: DocumentVulnerabilityInput,
  toolCallId: string,
  knownSecrets: string[],
  onProgress?: (message: string) => void,
  jobId?: string,
) {
  const { session } = ctx;
  ctx.abortSignal?.throwIfAborted();

  // Defense in depth: reject findings whose endpoint host is outside the
  // immutable engagement scope so a routing error can't write
  // infrastructure findings into the shared customer registry.
  try {
    assertFindingEndpointInScope(input.endpoint, ctx);
  } catch (error) {
    if (error instanceof ScopeViolationError) {
      return {
        success: false,
        error: error.message,
        message: `Finding endpoint rejected — out of scope: ${error.message}`,
      };
    }
    throw error;
  }

  const credentialIdsCheck = assertKnownCredentialIds(input.credentialIds, ctx);
  if (!credentialIdsCheck.ok) {
    return {
      success: false,
      error: credentialIdsCheck.message,
      message: `Finding credential provenance rejected: ${credentialIdsCheck.message}`,
    };
  }
  const credentialIds = credentialIdsCheck.credentialIds;
  const targetKey = (targetId?: string) =>
    targetId ?? ctx.target ?? session.targets[0] ?? "";
  const candidateTarget = targetKey(input.targetId);
  const candidateTargetIdentity = artifactHash(candidateTarget);
  const matchesCandidateTarget = (
    candidate: FindingCandidate | undefined,
    targetIdentity = candidateTargetIdentity,
  ) =>
    candidate !== undefined &&
    (candidate.targetIdentity ?? artifactHash(candidate.target)) ===
      targetIdentity;

  let pocEnv: Record<string, string> | undefined;
  if (input.useBrowserSession) {
    const browserSession = await readPocBrowserSession(ctx, input.endpoint);
    if (!browserSession.ok) {
      return {
        success: false,
        error: browserSession.message,
        message: `Finding PoC rejected: ${browserSession.message}`,
      };
    }
    pocEnv = browserSession.env;
    knownSecrets.push(...browserSession.secrets);
  }

  if (jobId) {
    const pocName = slugify(
      redactSecretValues(input.pocName, knownSecrets),
      12,
    );
    input = { ...input, pocName: `${jobId}-${pocName}` };
  }
  let poc: ScriptPocInput;
  try {
    poc = resolvePocScript(input, ctx, pocEnv);
  } catch (error) {
    if (
      error instanceof ScopeViolationError ||
      error instanceof DestructiveActionError ||
      error instanceof HttpPocError
    ) {
      const guidance =
        error instanceof ScopeViolationError && input.pocType !== "http"
          ? POC_PAYLOAD_URL_GUIDANCE
          : "";
      return {
        success: false,
        error: error.message,
        message: `Finding PoC rejected: ${error.message}${guidance}`,
      };
    }
    throw error;
  }

  // Resolve declared paths upfront so a bad declaration fails before
  // the POC runs; the checks themselves run post-execution on emitted bytes.
  let declaredArtifacts:
    | Array<{ path: string; language: PocType; scriptPath: string }>
    | undefined;
  if (input.generatedExecutableArtifacts) {
    try {
      declaredArtifacts = input.generatedExecutableArtifacts.map(
        (declared) => ({
          path: declared.path,
          language: declared.language,
          scriptPath: resolveDeclaredArtifactPath(ctx, declared.path),
        }),
      );
    } catch (error: unknown) {
      const errorMsg = error instanceof Error ? error.message : String(error);
      return {
        success: false,
        error: errorMsg,
        message: `Generated executable declaration rejected: ${errorMsg}`,
      };
    }
  }

  const ownedArtifacts = new Map<string, OwnedArtifact>();
  const durableAttemptId =
    ctx.backends && toolCallId
      ? artifactHash(JSON.stringify([session.id, ctx.subagentId, toolCallId]))
      : undefined;
  // A durable replay re-runs this call after its writes may have landed, so its
  // call-unique paths are overwritten rather than exclusively created.
  const replayable = durableAttemptId !== undefined;
  const reportSuffix = jobId ?? durableAttemptId ?? randomUUID();
  const candidateWriteId = durableAttemptId ?? randomUUID();
  let findingPersisted = false;
  let candidateKept = false;
  try {
    const derivedCandidateId = candidateIdFor(candidateTarget, input);
    const requestedCandidate = await readCandidate(
      ctx,
      input.candidateId ?? derivedCandidateId,
    );
    if (input.candidateId && !requestedCandidate) {
      return {
        success: false,
        error: `Unknown candidateId ${input.candidateId}`,
        message: `No unverified candidate ${input.candidateId} exists. Use the candidateId a previous inconclusive verification returned, or omit it.`,
      };
    }
    const savedCandidate =
      input.candidateId &&
      input.candidateId !== derivedCandidateId &&
      !matchesCandidateTarget(requestedCandidate)
        ? await readCandidate(ctx, derivedCandidateId)
        : requestedCandidate;
    const candidate = matchesCandidateTarget(savedCandidate)
      ? savedCandidate
      : undefined;
    const candidateId = candidate?.candidateId ?? derivedCandidateId;
    if (candidate?.duplicateOf) {
      const matchTitle = redactSecretValues(
        candidate.duplicateOf,
        ctx.secretValues,
      );
      return {
        success: false,
        duplicate: true,
        decision: "confirmed",
        candidateId,
        matchedFinding: matchTitle,
        message: `Candidate ${candidateId} duplicates existing finding "${matchTitle}". Skipping.`,
      };
    }
    if (candidate?.findingId) {
      if (replayable && /^[a-z0-9-]+$/.test(candidate.findingId)) {
        const root = findingsRoot(ctx);
        const mdFilename = `${candidate.findingId}.md`;
        const fs = resolveArtifactFs(ctx);
        const saved = await fs.readRaw(
          artifactPath(ctx, root, `${candidate.findingId}.json`),
        );
        if (
          saved.success &&
          sameFindingReport(saved.content, session.id, candidate.title)
        ) {
          const report = JSON.parse(saved.content) as FindingSummaryReport;
          const markdown = await fs.readRaw(
            artifactPath(ctx, root, mdFilename),
          );
          if (
            markdown.success &&
            markdown.content.split("\n", 1)[0] === `# ${report.title}`
          ) {
            await reconcileFindingSummary(ctx, report, mdFilename);
          }
        }
      }
      return {
        success: false,
        duplicate: true,
        candidateId,
        matchedFinding: candidate.findingId,
        message: `Candidate ${candidateId} is already confirmed as finding ${candidate.findingId}. Skipping.`,
      };
    }

    const settleDuplicate = async ({
      matchedFinding,
    }: DuplicateCheckResult) => {
      if (
        !candidate ||
        !matchedFinding ||
        (matchedFinding.targetId === undefined &&
          session.targets.length !== 1) ||
        !matchesCandidateTarget(
          candidate,
          artifactHash(targetKey(matchedFinding.targetId)),
        )
      )
        return {};
      ctx.abortSignal?.throwIfAborted();
      await writeCandidate(
        ctx,
        {
          ...candidate,
          status: "confirmed",
          duplicateOf: matchedFinding.title,
        },
        knownSecrets,
        candidate,
      );
      return { candidateId, decision: "confirmed" as const };
    };

    // Early dedup check — avoid POC execution + LLM calls for known vulns
    const materializedEvidence = formatMateriality(input);

    if (ctx.findingsRegistry) {
      const quickCheck = ctx.findingsRegistry.isDuplicate({
        title: input.title,
        description: input.description,
        endpoint: input.endpoint,
        severity: "MEDIUM",
        impact: input.impact,
        evidence: materializedEvidence,
        pocPath: "",
        remediation: input.remediation,
        ...(input.references && { references: input.references }),
        ...(input.vulnerabilityClass && {
          vulnerabilityClass: input.vulnerabilityClass,
        }),
        credentialIds,
      });
      if (quickCheck.duplicate) {
        const matchTitle = redactSecretValues(
          quickCheck.matchedFinding?.title ?? "unknown",
          ctx.secretValues,
        );
        return {
          success: false,
          duplicate: true,
          matchType: quickCheck.matchType,
          matchedFinding: matchTitle,
          ...(await settleDuplicate(quickCheck)),
          message: `Duplicate finding (${quickCheck.matchType}): already documented as "${matchTitle}". Skipping.`,
        };
      }
    }

    const portabilityErrors = pocPortabilityErrors(poc.pocContent, poc.pocType);
    if (portabilityErrors.length > 0) {
      return {
        success: false,
        portabilityFailed: true,
        message: `POC was not run: ${portabilityErrors.join(" ")} Revise pocContent.`,
      };
    }

    // Phase 1: Write & execute POC
    onProgress?.("Running proof of concept…");
    const executionPoc = {
      ...poc,
      pocName: redactSecretValues(poc.pocName, knownSecrets),
      pocDescription: redactSecretValues(poc.pocDescription, knownSecrets),
    };
    let preparedPoc = preparePoc(
      executionPoc,
      durableAttemptId ??
        (requestedCandidate || savedCandidate ? randomUUID() : undefined),
    );
    const retainedPoc = () => ({
      ...preparedPoc,
      pocContent: redactSecretValues(preparedPoc.pocContent, knownSecrets),
    });
    let retained = retainedPoc();
    let written = await writePoc(ctx, retained, replayable);
    if (
      !written.success &&
      (
        await resolveArtifactFs(ctx).readRaw(
          artifactPath(ctx, pocsRoot(ctx), preparedPoc.filename),
        )
      ).success
    ) {
      preparedPoc = preparePoc(executionPoc, randomUUID());
      retained = retainedPoc();
      written = await writePoc(ctx, retained, false);
    }
    if (!written.success) {
      throw new Error(
        written.error || `Failed to write PoC ${preparedPoc.filename}`,
      );
    }
    if (!written.replayed)
      ownedArtifacts.set(
        artifactPath(ctx, pocsRoot(ctx), preparedPoc.filename),
        {
          content: retained.pocContent,
          normalize: withoutCreatedLine,
        },
      );
    const pocResult = await executePoc(
      ctx,
      poc.pocType,
      preparedPoc,
      retained.pocContent !== preparedPoc.pocContent,
      (path, content, fs) =>
        ownedArtifacts.set(path, {
          content,
          normalize: withoutCreatedLine,
          staged: fs,
        }),
      pocEnv,
      knownSecrets,
    );

    if (!pocResult.success) {
      if (pocResult.syntaxCheck?.status === "invalid") {
        return {
          success: false,
          syntaxFailed: true,
          syntaxCheck: pocResult.syntaxCheck,
          message: `POC failed the native ${poc.pocType} syntax check before execution (${pocResult.syntaxCheck.detail}). Revise pocContent.`,
        };
      }
      return {
        success: false,
        pocFailed: true,
        stdout: pocResult.stdout,
        stderr: pocResult.stderr,
        exitCode: pocResult.exitCode,
        syntaxCheck: pocResult.syntaxCheck,
        message: `POC exited with code ${pocResult.exitCode ?? "unknown"}. Review the output and revise pocContent.${
          !input.useBrowserSession &&
          AUTH_FAILURE_PATTERN.test(`${pocResult.stdout}\n${pocResult.stderr}`)
            ? POC_BROWSER_SESSION_GUIDANCE
            : ""
        }`,
      };
    }

    const { filename, stdout, stderr, exitCode } = pocResult;
    const pocPath = `pocs/${filename}`;

    // Declared executables are checked against the emitted bytes before
    // the judge spends an LLM call; the wrapper's verdict never covers them.
    const generatedArtifactChecks: GeneratedArtifactCheck[] = [];
    if (declaredArtifacts) {
      for (const declared of declaredArtifacts) {
        generatedArtifactChecks.push({
          path: declared.path,
          language: declared.language,
          ...(await checkScriptSyntax(ctx, {
            language: declared.language,
            runner: POC_RUNNERS[declared.language],
            scriptPath: declared.scriptPath,
            abortSignal: ctx.abortSignal,
          })),
        });
      }
      const invalid = generatedArtifactChecks.find(
        (check) => check.status === "invalid",
      );
      if (invalid) {
        return {
          success: false,
          syntaxFailed: true,
          syntaxCheck: pocResult.syntaxCheck,
          generatedArtifactChecks,
          message: `Generated executable ${invalid.path} failed its native ${invalid.language} syntax check (${invalid.detail}). Revise the POC to emit valid ${invalid.language} or fix the declaration.`,
        };
      }
    }

    // Phase 2: LLM Finding Judge
    const judgeInput: FindingJudgeInput = {
      pocScript: poc.pocContent,
      pocType: poc.pocType,
      pocPath,
      target: ctx.target ?? ctx.session.targets[0],
      ...(pocEnv ? { pocEnvironment: Object.keys(pocEnv) } : {}),
      pocOutput: {
        stdout: stdout || "",
        stderr: stderr || "",
        exitCode: exitCode ?? 0,
      },
      claim: {
        title: input.title,
        description: input.description,
        impact: input.impact,
        evidence: materializedEvidence,
        endpoint: input.endpoint,
        vulnerabilityClass: input.vulnerabilityClass,
      },
    };

    // Run the judge as a proper nested subagent through the spawner —
    // child bus + explicit lifecycle so its stream nests under the worker
    // that invoked document_vulnerability. `error` is only set by the
    // infrastructure-failure fallback, so a judge that completed and
    // rejected the finding still counts as "completed".
    onProgress?.(
      "Proof of concept completed. Finding Judge is validating the evidence…",
    );
    const spawner = ctx.subagentSpawner;
    let judgeResult: FindingJudgeResult;
    try {
      const spawned = await spawner.spawn<
        FindingJudgeResult | ChildDeadlineResult
      >({
        spec: {
          type: "agent",
          agent: "finding-judge",
          task: "",
          input: { finding: judgeInput, target: ctx.target },
        },
        runtime: {
          session: ctx.session,
          ...getModelSettings(ctx),
          abortSignal: ctx.abortSignal,
          sandbox: ctx.sandbox,
          ...inheritRuntime(ctx),
          callbacks: ctx.callbacks,
          // The judge reruns the PoC, so it needs the session the PoC ran with.
          ...(pocEnv
            ? {
                environmentVariables: {
                  ...ctx.environmentVariables,
                  ...pocEnv,
                },
                secretValues: knownSecrets,
              }
            : {}),
        },
        parentBus: ctx.eventBus,
        subagentName: "Finding Judge",
        lifecycleInput: { title: input.title, endpoint: input.endpoint },
        parentSubagentId: ctx.subagentId,
        parentToolCallId: toolCallId,
      });
      judgeResult = isChildDeadlineResult(spawned)
        ? judgeResultAtDeadline(spawned, ctx.model)
        : normalizeJudgeResult(spawned);
    } catch (err) {
      ctx.abortSignal?.throwIfAborted();
      judgeResult = createJudgeFailureResult(err, ctx.model);
      log.warn("Agentic validation failed", {
        model: judgeResult.error?.model,
        type: judgeResult.error?.type,
        message: judgeResult.error?.message,
      });
    }

    ctx.abortSignal?.throwIfAborted();

    const settledCandidate = (
      status: VerificationDecision,
      findingId?: string,
    ): FindingCandidate => ({
      candidateId,
      status,
      target: candidateTarget,
      targetIdentity: candidateTargetIdentity,
      title: input.title,
      endpoint: input.endpoint,
      ...(input.vulnerabilityClass
        ? { vulnerabilityClass: input.vulnerabilityClass }
        : {}),
      ...(status === "inconclusive" ? { pocPath } : {}),
      ...(findingId ? { findingId } : {}),
      attempts: candidate?.attempts.some(
        (attempt) => attempt.writeId === candidateWriteId,
      )
        ? candidate.attempts
        : [
            ...(candidate?.attempts ?? []),
            candidateAttempt(judgeResult, candidateWriteId),
          ],
    });

    if (judgeResult.decision === "inconclusive") {
      // Keep the PoC and its output so a later verification can settle this claim.
      await writePocOutputSidecar(
        ctx,
        filename,
        stdout || "",
        stderr || "",
        exitCode ?? 0,
        executionPoc.pocDescription,
        (path, content) =>
          ownedArtifacts.set(path, { content, normalize: normalizePocOutput }),
        true,
        replayable,
      );
      ctx.abortSignal?.throwIfAborted();
      await writeCandidate(
        ctx,
        settledCandidate("inconclusive"),
        knownSecrets,
        candidate,
      );
      candidateKept = true;
      const unavailableReason = judgeResult.unavailableReason;
      return {
        success: false,
        verificationInconclusive: true,
        decision: judgeResult.decision,
        unavailableReason,
        candidateId,
        title: redactSecretValues(input.title, ctx.secretValues),
        endpoint: redactSecretValues(input.endpoint, ctx.secretValues),
        ...(input.vulnerabilityClass
          ? { vulnerabilityClass: input.vulnerabilityClass }
          : {}),
        pocPath,
        judgeReasoning: judgeResult.reasoning,
        judgeConcerns: judgeResult.concerns,
        judgeConfidence: judgeResult.confidence,
        message: `Verification could not settle this claim (${unavailableReason}): ${judgeResult.reasoning}\nIt is kept as unverified candidate ${candidateId}, not a finding. ${
          unavailableReason === "observation-not-independent"
            ? "The Judge did not provide an independently grounded observation. Do not retry this unchanged candidate."
            : `Resolve the cause and call document_vulnerability again with candidateId "${candidateId}".`
        }`,
      };
    }

    const isVulnerability = judgeResult.findingType === "vulnerability";
    const impactAssessment = judgeResult.impactAssessment;
    const demonstratedImpact =
      impactAssessment?.status === "demonstrated" &&
      impactAssessment.effect.trim() &&
      judgeResult.toolEvidence?.some((observation) => observation.trim())
        ? impactAssessment
        : undefined;
    if (
      judgeResult.decision !== "confirmed" ||
      judgeResult.error ||
      !isVulnerability ||
      !demonstratedImpact
    ) {
      if (candidate) {
        await writeCandidate(
          ctx,
          settledCandidate(judgeResult.decision),
          knownSecrets,
          candidate,
        );
      }
      const confirmed =
        judgeResult.decision === "confirmed" && !judgeResult.error;
      const reasons = [
        !confirmed
          ? judgeResult.reasoning
          : isVulnerability
            ? `The evidence does not establish the claimed security impact. ${judgeResult.reasoning}`
            : `The judge classified this as ${judgeResult.findingType}, not an exploitable vulnerability. ${judgeResult.reasoning}`,
      ];
      if (
        isVulnerability &&
        !judgeResult.error &&
        impactAssessment &&
        impactAssessment.status !== "demonstrated"
      ) {
        if (impactAssessment.effect.trim()) {
          reasons.push(`Observed effect: ${impactAssessment.effect}`);
        }
        if (impactAssessment.prerequisites.length) {
          reasons.push(
            `Prerequisites: ${impactAssessment.prerequisites.join("; ")}`,
          );
        }
      }
      const reason = reasons.join("\n");
      return {
        success: false,
        judgeRejected: true,
        decision: judgeResult.decision,
        ...(judgeResult.observation
          ? { judgeObservation: judgeResult.observation }
          : {}),
        ...(candidate ? { candidateId } : {}),
        judgeReasoning: reason,
        judgeConcerns: judgeResult.concerns,
        judgeConfidence: judgeResult.confidence,
        message: `Finding rejected by validation judge: ${reason}`,
      };
    }

    ctx.abortSignal?.throwIfAborted();

    // Write sidecar only after judge acceptance (avoid wasted I/O on rejection)
    const savedPocOutput = await writePocOutputSidecar(
      ctx,
      filename,
      stdout || "",
      stderr || "",
      exitCode ?? 0,
      executionPoc.pocDescription,
      (path, content) =>
        ownedArtifacts.set(path, { content, normalize: normalizePocOutput }),
      false,
      replayable,
    );

    // Build structured evidence file links
    const evidenceFiles: EvidenceFileEntry[] = [];

    if (savedPocOutput) {
      evidenceFiles.push({
        path: `pocs/${filename}.output.json`,
        type: "poc-output",
        description: `POC execution output for ${filename}`,
      });
    }

    // Phase 3: CVSS 4.0 scoring
    const timestamp = new Date().toISOString();
    const reportDatePrefix = durableAttemptId
      ? ""
      : `${timestamp.split("T")[0]}-`;
    const sanitizedTitle = redactSecretValues(input.title, knownSecrets);

    const outputDir = findingsRoot(ctx);

    let evidenceForPrompt = materializedEvidence;

    if (materializedEvidence.length > EVIDENCE_FILE_THRESHOLD) {
      const evidenceFilename = `${reportDatePrefix}${slugify(sanitizedTitle, 40)}-${reportSuffix}-evidence.txt`;
      const evidenceFilePath = artifactPath(ctx, outputDir, evidenceFilename);
      const evidenceWrite = await writeReplayable(
        ctx,
        evidenceFilePath,
        materializedEvidence,
        (existing) => existing === materializedEvidence,
      );
      if (!evidenceWrite.success) {
        throw new Error(
          evidenceWrite.error || `Failed to write ${evidenceFilePath}`,
        );
      }
      evidenceForPrompt =
        materializedEvidence.substring(0, EVIDENCE_FILE_THRESHOLD) +
        `\n... [truncated — full output saved to ${evidenceFilename}]`;
      if (!evidenceWrite.replayed)
        ownedArtifacts.set(evidenceFilePath, { content: materializedEvidence });
      evidenceFiles.push({
        path: `findings/${evidenceFilename}`,
        type: "raw-evidence",
        description: `Full evidence output (${materializedEvidence.length} bytes)`,
      });
    }

    let cvssResult: CVSSScorerResult = FALLBACK_CVSS;
    let cvssWarning: string | undefined;

    onProgress?.(
      "Finding Judge accepted the finding. Calculating CVSS severity…",
    );
    const cvssInput: CVSSScorerInput = {
      finding: {
        title: input.title,
        description: input.description,
        impact: demonstratedImpact.effect,
        evidence: evidenceForPrompt,
        endpoint: input.endpoint,
        remediation: input.remediation,
        vulnerabilityClass: input.vulnerabilityClass,
      },
      verifiedImpact: {
        effect: demonstratedImpact.effect,
        prerequisites: demonstratedImpact.prerequisites,
      },
      agentMessages: [],
    };

    // Deliberately no retry: an identical re-prompt seconds later has
    // never recovered a scorer failure.
    try {
      cvssResult = await scoreFindingWithCVSS(
        cvssInput,
        ctx.model!,
        ctx.authConfig,
        ctx.abortSignal,
        ctx.session.id,
        {
          reasoning: ctx.reasoning,
          languageModelMiddleware: ctx.languageModelMiddleware,
          usageRecorder: ctx.usageRecorder,
        },
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      const cancelled = ctx.abortSignal?.aborted === true;

      cvssWarning = cancelled
        ? `CVSS scoring cancelled, using estimated MEDIUM severity.`
        : `CVSS scoring failed (${msg}), using estimated MEDIUM severity.`;
      cvssResult = FALLBACK_CVSS;

      log.warn("CVSS scoring fell back to estimated MEDIUM severity", {
        error: msg,
        cancelled,
        model: ctx.model,
        sessionId: session.id,
        finding: input.title,
      });
    }

    ctx.abortSignal?.throwIfAborted();
    onProgress?.("Validation complete. Saving finding…");
    const severity =
      cvssResult.severity === "NONE" ? "LOW" : cvssResult.severity;
    const impact = `${demonstratedImpact.effect}${
      demonstratedImpact.prerequisites.length
        ? `\n\n**Prerequisites:**\n\n${demonstratedImpact.prerequisites.map((prerequisite) => `- ${prerequisite}`).join("\n")}`
        : ""
    }`;

    // Phase 4: Build finding and register with dedup
    const finding: Finding = {
      title: sanitizedTitle,
      description: input.description,
      impact,
      evidence: materializedEvidence,
      endpoint: input.endpoint,
      pocPath,
      remediation: input.remediation,
      ...(input.references && { references: input.references }),
      ...(input.vulnerabilityClass && {
        vulnerabilityClass: input.vulnerabilityClass,
      }),
      severity: severity as Finding["severity"],
      ...(evidenceFiles.length > 0 && { evidenceFiles }),
      ...(input.attackPath &&
        input.attackPath.length > 0 && { attackPath: input.attackPath }),
      ...(input.targetId && { targetId: input.targetId }),
      credentialIds,
    };

    if (ctx.findingsRegistry) {
      const check = await ctx.findingsRegistry.register(finding);
      if (check.duplicate) {
        const matchTitle = redactSecretValues(
          check.matchedFinding?.title ?? "unknown",
          ctx.secretValues,
        );
        return {
          success: false,
          duplicate: true,
          matchType: check.matchType,
          matchedFinding: matchTitle,
          ...(await settleDuplicate(check)),
          message: `Duplicate finding (${check.matchType}): already documented as "${matchTitle}". Skipping.`,
        };
      }
    }

    // Phase 5: Persist finding
    const findingWithMeta = {
      ...finding,
      timestamp,
      sessionId: session.id,
      target: session.targets[0],
      pocOutput: {
        stdout: stdout || "",
        stderr: stderr || "",
        exitCode: exitCode ?? 0,
        executedAt: timestamp,
      },
      cwes: cvssResult.cwes,
      cvss: {
        scored: cvssWarning === undefined,
        warning: cvssWarning && redactSecretValues(cvssWarning, knownSecrets),
        score: cvssResult.score,
        severity: cvssResult.severity,
        vectorString: cvssWarning ? "" : cvssResult.vectorString,
        metrics: cvssResult.metrics,
        scoreType: cvssResult.scoreType,
        reasoning: cvssResult.reasoning,
      },
      judge: {
        decision: judgeResult.decision,
        observation:
          judgeResult.observation === undefined
            ? undefined
            : redactSecretValues(judgeResult.observation, knownSecrets),
        evidenceIds: judgeResult.evidenceIds,
        findingType: judgeResult.findingType,
        confidence: judgeResult.confidence,
        reasoning: judgeResult.reasoning,
        concerns: judgeResult.concerns,
        verificationSteps: judgeResult.verificationSteps,
        toolEvidence: judgeResult.toolEvidence,
        reproducedPoc: judgeResult.reproducedPoc,
        impactAssessment,
        webResearchUsed: judgeResult.webResearchUsed,
        limitations: judgeResult.limitations,
      },
    };
    let reportedFinding = findingWithMeta;
    const reportWarningFor = (report: typeof findingWithMeta) =>
      report.cvss.scored
        ? undefined
        : (report.cvss.warning ?? report.cvss.reasoning);

    const findingId = `${reportDatePrefix}${slugify(sanitizedTitle, 50)}-${reportSuffix}`;
    const jsonFilename = `${findingId}.json`;
    const mdFilename = `${findingId}.md`;
    const jsonPath = artifactPath(ctx, outputDir, jsonFilename);
    const mdPath = artifactPath(ctx, outputDir, mdFilename);

    try {
      const jsonContent = JSON.stringify(findingWithMeta, null, 2);
      const jsonWrite = await writeReplayable(
        ctx,
        jsonPath,
        jsonContent,
        (existing) =>
          sameFindingReport(existing, session.id, findingWithMeta.title),
      );
      if (!jsonWrite.success) {
        throw new Error(jsonWrite.error || `Failed to write ${jsonPath}`);
      }
      if (jsonWrite.replayed) {
        reportedFinding = JSON.parse(
          jsonWrite.savedContent,
        ) as typeof findingWithMeta;
      } else
        ownedArtifacts.set(jsonPath, {
          content: jsonContent,
          normalize: normalizeFindingJson,
        });

      const reportWarning = reportWarningFor(reportedFinding);
      const cvssSection = reportWarning
        ? `## CVSS 4.0 Assessment

**Warning:** ${reportWarning}

**Score:** ${reportedFinding.cvss.score} / 10.0 (${reportedFinding.cvss.severity})
**Score Type:** ${reportedFinding.cvss.scoreType}`
        : `## CVSS 4.0 Assessment

**Score:** ${reportedFinding.cvss.score} / 10.0 (${reportedFinding.cvss.severity})
**Vector:** \`${reportedFinding.cvss.vectorString}\`
**Score Type:** ${reportedFinding.cvss.scoreType}

**Reasoning:** ${reportedFinding.cvss.reasoning}`;

      const cweSection = reportedFinding.cwes?.length
        ? `## CWE Classification

${reportedFinding.cwes.map((cwe) => `- **${cwe.id}**${hasCanonicalName(cwe) ? `: ${cwe.name}` : ""} — ${cwe.reasoning}`).join("\n")}`
        : "";

      const hasLargeEvidence = reportedFinding.evidenceFiles?.some(
        (ef) => ef.type === "raw-evidence",
      );
      const evidenceSection = hasLargeEvidence
        ? `## Evidence

\`\`\`
${reportedFinding.evidence.substring(0, 5_000)}
\`\`\`

> Full evidence output: see evidence files below`
        : `## Evidence

\`\`\`
${reportedFinding.evidence}
\`\`\``;

      const evidenceFilesSection = reportedFinding.evidenceFiles?.length
        ? `## Evidence Files

${reportedFinding.evidenceFiles.map((ef) => `- **[${ef.type}]** \`${ef.path}\` — ${ef.description}`).join("\n")}`
        : "";

      const headerLines = [
        `**Severity:** ${reportWarning ? `${reportedFinding.severity} (estimated)` : reportedFinding.severity}`,
        `**CVSS 4.0 Score:** ${reportWarning ? "N/A" : `${reportedFinding.cvss.score} (${reportedFinding.cvss.severity})`}`,
        ...(reportWarning
          ? []
          : [`**Vector:** \`${reportedFinding.cvss.vectorString}\``]),
        `**Target:** ${reportedFinding.target}`,
        `**Endpoint:** ${reportedFinding.endpoint}`,
        `**Date:** ${reportedFinding.timestamp}`,
        `**Session:** ${reportedFinding.sessionId}`,
      ];

      const impactSection = `**Verified effect:** ${reportedFinding.impact}`;

      const markdown = `# ${reportedFinding.title}

${headerLines.join("  \n")}

## Description

${reportedFinding.description}

## Impact

${impactSection}

${cvssSection}

${cweSection ? `${cweSection}\n\n` : ""}${evidenceSection}

${evidenceFilesSection ? `${evidenceFilesSection}\n\n` : ""}## POC

Path: \`${reportedFinding.pocPath}\`

## Remediation

${reportedFinding.remediation}

${reportedFinding.references ? `## References\n\n${reportedFinding.references}` : ""}

---

*This finding was automatically documented by the Pensar penetration testing agent.*
`;

      const mdHeading = markdown.split("\n", 1)[0];
      const mdWrite = await writeReplayable(
        ctx,
        mdPath,
        markdown,
        (existing) => existing.split("\n", 1)[0] === mdHeading,
      );
      if (!mdWrite.success) {
        throw new Error(mdWrite.error || `Failed to write ${mdPath}`);
      }
      if (!mdWrite.replayed)
        ownedArtifacts.set(mdPath, {
          content: markdown,
          normalize: normalizeFindingMarkdown,
        });

      await reconcileFindingSummary(ctx, reportedFinding, mdFilename);
    } catch (writeError: unknown) {
      if (ctx.findingsRegistry) {
        await ctx.findingsRegistry.unregister(finding);
      }
      throw writeError;
    }

    findingPersisted = true;
    let candidateUpdateWarning: string | undefined;
    if (candidate) {
      try {
        await writeCandidate(
          ctx,
          settledCandidate("confirmed", findingId),
          knownSecrets,
          candidate,
        );
      } catch (error) {
        candidateUpdateWarning =
          "The report was saved, but the candidate record could not be updated.";
        log.warn(candidateUpdateWarning, { candidateId, error });
      }
    }
    ctx.documentedFindingTitles?.add(finding.title.trim());
    const typeTag = reportedFinding.severity;
    const reportWarning = reportWarningFor(reportedFinding);
    const resultMessage = reportWarning
      ? `Finding documented: [${typeTag}] ${reportedFinding.title} (${reportWarning})`
      : `Finding documented: [${typeTag}] ${reportedFinding.title}`;

    return {
      success: true,
      decision: judgeResult.decision,
      ...(candidate ? { candidateId } : {}),
      finding: reportedFinding,
      filepath: mdPath,
      message: candidateUpdateWarning
        ? `${resultMessage}. ${candidateUpdateWarning}`
        : resultMessage,
      ...(candidateUpdateWarning ? { candidateUpdateWarning } : {}),
      syntaxCheck: pocResult.syntaxCheck,
      ...(generatedArtifactChecks.length > 0
        ? { generatedArtifactChecks }
        : {}),
    };
  } catch (error: unknown) {
    const errorMsg = error instanceof Error ? error.message : String(error);
    return {
      success: false,
      error: errorMsg,
      message: `Failed to document finding: ${errorMsg}`,
    };
  } finally {
    // Removes only this call's own files when it neither published nor kept a
    // candidate, even after cancellation. Files a saved candidate references are
    // kept for the whole run: Console's sandbox teardown removes them, and local
    // runs keep them with the session.
    const cleanupCtx = { ...ctx, abortSignal: undefined };
    for (const [path, artifact] of ownedArtifacts) {
      const { content, staged } = artifact;
      if (staged && ctx.backends) {
        // A durable backend can redact read-back bytes; this scratch path was exclusively created for this call.
        try {
          await staged(cleanupCtx).delete(path, {
            expected: content,
            cleanupAfterAbort: true,
          });
        } catch (error) {
          log.warn("Could not remove staged finding artifact", { path, error });
        }
      } else if (staged || (!findingPersisted && !candidateKept)) {
        await deleteArtifact(cleanupCtx, path, artifact, staged?.(cleanupCtx));
      }
    }
  }
}

// ---------------------------------------------------------------------------
// POC Execution
// ---------------------------------------------------------------------------

interface PocExecResult {
  success: boolean;
  filename: string;
  stdout?: string;
  stderr?: string;
  exitCode?: number;
  /** Parse-only verdict for the staged executable; separate from write receipts. */
  syntaxCheck?: ScriptSyntaxResult;
}

type GeneratedArtifactCheck = ScriptSyntaxResult & {
  path: string;
  language: PocType;
};

/**
 * Resolves a declared generated-artifact path from the PoC's execution cwd
 * (ctx.agentCwd, where the PoC actually runs and emits), then confines it to
 * the agent's file workspace — escapes fail clearly so a declaration can
 * never silently inspect a file outside it. Symlink escapes are additionally
 * caught by the read-back's canonical containment check.
 */
function resolveDeclaredArtifactPath(
  ctx: ToolContext,
  declared: string,
): string {
  const api = declaredPathApi(ctx);
  // Both execution cwd and workspace boundary per the platform the selected
  // backend commands run on; they legitimately differ for helper agents.
  const executionCwd = ctx.agentCwd;
  const workspaceRoot = ctx.fileWorkspaceRoot ?? ctx.agentCwd;
  const resolved = api.isAbsolute(declared)
    ? declared
    : api.resolve(executionCwd, declared);
  const rel = api.relative(workspaceRoot, resolved);
  // Exact parent or separator-anchored escape only: `..hidden` and
  // `...emit.js` are in-workspace names, `..` and `../…` (platform
  // separator) escape.
  if (rel === ".." || rel.startsWith(`..${api.sep}`) || api.isAbsolute(rel)) {
    throw new Error(
      `Path escapes the file workspace: ${declared.slice(0, 200)}`,
    );
  }
  return resolved;
}

// Injected backends own their path dialect (command.platform, defaulting to
// POSIX per the transport contract); the classic sandbox follows its type;
// local execution follows the host.
function declaredPathApi(ctx: ToolContext) {
  if (ctx.backends)
    return resolveBackends(ctx).command.platform === "windows" ? win32 : posix;
  if (ctx.sandbox) return ctx.sandbox.type === "windows" ? win32 : posix;
  return path;
}

function stagedPocPath(ctx: ToolContext, filename: string): string {
  const paths = ctx.sandbox?.type === "windows" ? win32 : posix;
  return paths.join(
    ctx.fileWorkspaceRoot ?? ctx.agentCwd,
    ".pensar",
    "pocs",
    filename,
  );
}

/**
 * Executes the saved POC through the resolved command backend, preserving
 * the owned execution location.
 */
async function executePoc(
  ctx: ToolContext,
  pocType: PocType,
  { filename, pocContent }: ReturnType<typeof preparePoc>,
  needsPrivateCopy: boolean,
  onStaged: (
    path: string,
    content: string,
    fs: typeof resolveArtifactFs,
  ) => void,
  envVars: Record<string, string> | undefined,
  knownSecrets: string[],
): Promise<PocExecResult> {
  const pocPath = artifactPath(ctx, pocsRoot(ctx), filename);

  let executionPath = pocPath;
  const artifactFs = resolveArtifactFs(ctx, {
    maxTextFileBytes: SCRIPT_SYNTAX_CHECK_MAX_BYTES,
  });
  let syntaxFs: typeof artifactFs | undefined = artifactFs;
  if (!ctx.backends && ctx.sandbox) {
    executionPath = stagedPocPath(ctx, filename);
    const fs = resolveBackends(ctx).fs;
    let staged = await fs.write(executionPath, pocContent, { mode: "create" });
    if (!staged.success && (await fs.readRaw(executionPath)).success) {
      executionPath = stagedPocPath(ctx, `${randomUUID()}-${filename}`);
      staged = await fs.write(executionPath, pocContent, { mode: "create" });
    }
    if (!staged.success)
      throw new Error(staged.error || `Failed to stage PoC ${executionPath}`);
    onStaged(executionPath, pocContent, (ctx) => resolveBackends(ctx).fs);
    syntaxFs = undefined;
  } else if (needsPrivateCopy) {
    executionPath = artifactPath(ctx, pocsRoot(ctx), `.execution-${filename}`);
    const staged = await artifactFs.write(executionPath, pocContent, {
      mode: "create",
      permissions: 0o600,
    });
    if (!staged.success)
      throw new Error(staged.error || "Failed to stage private PoC");
    onStaged(executionPath, pocContent, resolveArtifactFs);
  }

  // Check the executable's own staged bytes (the remote staged copy, not the
  // retained artifact, when execution is remote); invalid skips the run since
  // the same runner and dialect would fail identically. The retained local
  // PoC is read through the byte-capped artifact owner because it may live
  // outside a confined helper workspace; staged copies and declared artifacts
  // use the workspace backend that owns them.
  const syntaxCheck = await checkScriptSyntax(ctx, {
    language: pocType,
    runner: POC_RUNNERS[pocType],
    scriptPath: executionPath,
    abortSignal: ctx.abortSignal,
    fs: syntaxFs,
  });
  if (syntaxCheck.status === "invalid") {
    return { success: false, filename, syntaxCheck };
  }

  const ran = await runPocScript(
    ctx,
    POC_RUNNERS[pocType],
    executionPath,
    60,
    envVars,
  );
  const exitCode = ran.exitCode;
  // Output is returned to the model and persisted with the finding.
  const stdout = redactSecretValues(ran.stdout, knownSecrets);
  const stderr = redactSecretValues(ran.stderr, knownSecrets);

  if (exitCode !== 0) {
    return { success: false, filename, stdout, stderr, exitCode, syntaxCheck };
  }

  return { success: true, filename, stdout, stderr, exitCode, syntaxCheck };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** A replayed PoC differs from the original only in its generated `Created:` header line. */
function withoutCreatedLine(content: string): string {
  return content.replace(
    /^(?:#|\/\/) Created: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\n(?=\n)/m,
    "",
  );
}

function writePoc(
  ctx: ToolContext,
  { filename, pocContent }: ReturnType<typeof preparePoc>,
  replayable: boolean,
): Promise<WriteResult & { replayed?: boolean }> {
  const path = artifactPath(ctx, pocsRoot(ctx), filename);
  const permissions = !isRealSandbox(ctx) ? { permissions: 0o755 } : {};
  return replayable
    ? writeReplayable(
        ctx,
        path,
        pocContent,
        (existing) =>
          withoutCreatedLine(existing) === withoutCreatedLine(pocContent),
        permissions,
      )
    : writeArtifact(ctx, path, pocContent, { mode: "create", ...permissions });
}

function sanitizeFilename(str: string): string {
  return str
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_|_$/g, "")
    .substring(0, 50);
}

/**
 * Validates PoC script for POSIX portability issues.
 * Returns array of warning messages for non-portable patterns.
 */
export function validatePocPortability(
  content: string,
  pocType: PocType,
): string[] {
  return [
    ...pocPortabilityErrors(content, pocType),
    ...pocPortabilityAdvisories(content, pocType),
  ];
}

const GREP_SHORT_OPTIONS_WITH_OPERAND = "efABCmdD";
const GREP_LONG_OPTIONS_WITH_OPERAND =
  /^--(regexp|file|after-context|before-context|context|max-count|devices|directories|include|exclude|exclude-dir|exclude-from|label|color|colour|binary-files)$/;

/** True when a grep command sets -P; an option's operand (`grep -e -P`) is a pattern, not a flag. */
function grepUsesPerlRegex(code: string): boolean {
  for (const [, args] of code.matchAll(/\bgrep\b([^|;&\n]*)/g)) {
    const tokens = args.split(/\s+/).filter(Boolean);
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token === "--") break;
      if (token === "--perl-regexp") return true;
      if (GREP_LONG_OPTIONS_WITH_OPERAND.test(token)) i++;
      if (!/^-[a-zA-Z0-9]+$/.test(token)) continue;
      for (let j = 1; j < token.length; j++) {
        if (token[j] === "P") return true;
        if (GREP_SHORT_OPTIONS_WITH_OPERAND.includes(token[j])) {
          if (j === token.length - 1) i++;
          break;
        }
      }
    }
  }
  return false;
}

/**
 * Non-portable commands that reject a bash PoC before it runs. Heredocs,
 * quoted strings and comments are dropped first so only command words and their flags match;
 * a command hidden inside quotes is missed rather than wrongly rejected.
 */
export function pocPortabilityErrors(
  content: string,
  pocType: PocType,
): string[] {
  if (pocType !== "bash") return [];
  const code = content
    .replace(/<<-?\s*(['"]?)(\w+)\1[^\n]*\n[\s\S]*?\n\s*\2\b/g, "")
    .replace(/'[^']*'|"[^"]*"/g, '""')
    .replace(/(^|\s)#.*$/gm, "$1");
  const errors: string[] = [];

  if (grepUsesPerlRegex(code)) {
    errors.push(
      "Non-portable: grep -P or grep -oP (Perl regex) detected. Use grep -E (extended regex) or grep -o instead for macOS/BusyBox compatibility.",
    );
  }

  if (
    /(\|\s*bc\b|^\s*bc\b|\$\(\s*bc\b|`\s*bc\b)/m.test(code) &&
    !/which\s+bc|command\s+-v\s+bc/.test(code)
  ) {
    errors.push(
      "Non-portable: bc command detected but not installed in sandbox. Use $(( )) shell arithmetic, awk, or python3 -c instead.",
    );
  }

  if (/(^|[|;&(`]|\s)stat\s+-c/m.test(code)) {
    errors.push(
      "Non-portable: stat -c is GNU-specific. Use wc -c for a size or ls -l for other fields.",
    );
  }

  if (/(^|[|;&(`]|\s)date\s+--[a-z]/m.test(code)) {
    errors.push(
      "Non-portable: GNU date long options (--rfc-3339, etc.) may not work on BSD/macOS. Use date with standard format strings instead (date -u +%Y-%m-%dT%H:%M:%SZ).",
    );
  }

  return errors;
}

function pocPortabilityAdvisories(content: string, pocType: PocType): string[] {
  if (pocType !== "bash") return [];
  if (
    /\bseq\b/.test(content) &&
    !/which\s+seq|command\s+-v\s+seq/.test(content)
  ) {
    return [
      "Potentially non-portable: seq may not be available. Consider using for i in $(seq ...) with a fallback or brace expansion {1..N}.",
    ];
  }
  return [];
}

function preparePoc(
  input: {
    pocName: string;
    pocType: PocType;
    pocContent: string;
    pocDescription: string;
  },
  attemptId?: string,
): { filename: string; pocContent: string } {
  const sanitizedName = sanitizeFilename(input.pocName);
  const filename = `poc_${sanitizedName}${attemptId ? `-${attemptId}` : ""}${POC_EXTENSIONS[input.pocType]}`;

  let pocContent = input.pocContent.trim();

  // Validate portability before preparing the script
  const portabilityWarnings = pocPortabilityAdvisories(
    pocContent,
    input.pocType,
  );
  if (portabilityWarnings.length > 0) {
    log.warn(
      `PoC portability warnings for ${filename}: ${portabilityWarnings.join("; ")}`,
    );
  }

  if (!pocContent.startsWith("#!")) {
    const shebangs: Record<string, string> = {
      bash: "#!/bin/bash\nset -e\n\n",
      python: "#!/usr/bin/env python3\n\n",
      javascript: "#!/usr/bin/env node\n\n",
    };
    pocContent = shebangs[input.pocType] + pocContent;
  }

  const commentChar = input.pocType === "javascript" ? "//" : "#";
  const commentedDescription = input.pocDescription
    .split(/\r\n?|\n/)
    .join(`\n${commentChar} `);
  const header = `${commentChar} POC: ${commentedDescription}\n${commentChar} Created: ${new Date().toISOString()}\n\n`;
  pocContent = pocContent.replace(/^#!.*\n/, (match) => match + header);

  return { filename, pocContent };
}

async function writePocOutputSidecar(
  ctx: ToolContext,
  filename: string,
  stdout: string,
  stderr: string,
  exitCode: number,
  description: string,
  onWritten: (path: string, content: string) => void,
  required = false,
  replayable = false,
): Promise<boolean> {
  const outputPath = artifactPath(
    ctx,
    pocsRoot(ctx),
    `${filename}.output.json`,
  );

  const content = JSON.stringify(
    {
      stdout,
      stderr,
      exitCode,
      executedAt: new Date().toISOString(),
      pocFile: filename,
      description,
    },
    null,
    2,
  );
  const result = replayable
    ? await writeReplayable(ctx, outputPath, content, (existing) => {
        try {
          return (
            (JSON.parse(existing) as { pocFile?: string }).pocFile === filename
          );
        } catch {
          return false;
        }
      })
    : await writeArtifact(ctx, outputPath, content, { mode: "create" });
  if (result.success) {
    if (!("replayed" in result && result.replayed))
      onWritten(outputPath, content);
    return true;
  }
  if (required) {
    throw new Error(result.error || "Failed to write PoC output sidecar");
  }
  log.warn("Failed to write PoC output sidecar", {
    error: result.error,
    filename,
  });
  return false;
}

/** Executes the prepared PoC through the resolved command transport. */
async function runPocScript(
  ctx: ToolContext,
  runner: string,
  scriptPath: string,
  timeoutSeconds: number,
  envVars?: Record<string, string>,
): Promise<{ stdout: string; stderr: string; exitCode: number }> {
  const result = await collectCommand(
    resolveScriptRunner(ctx)(runner, scriptPath, {
      timeoutSeconds,
      abortSignal: ctx.abortSignal,
      ...(envVars ? { envVars } : {}),
    }),
  );
  return {
    ...result,
    stdout:
      result.stdout +
      (result.stdoutTruncated
        ? "\n\n(INCOMPLETE — stdout capture truncated at the byte limit)"
        : ""),
    stderr:
      result.stderr +
      (result.stderrTruncated
        ? "\n\n(INCOMPLETE — stderr capture truncated at the byte limit)"
        : ""),
  };
}
