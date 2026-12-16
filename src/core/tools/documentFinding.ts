import { createHash } from "node:crypto";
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
  type FindingJudgeResult,
  normalizeJudgeResult,
} from "../findings/judge";
import type {
  VerificationDecision,
  VerificationUnavailableReason,
} from "../findings/verification";
import { inheritRuntime } from "../harness/inheritRuntime";
import type { Finding } from "../harness/types";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";
import { collectCommand } from "./backends/collectCommand";
import {
  appendArtifactSummary,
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
      "Run validation as a managed background job. Defaults to true: returns a jobId immediately and delivers the final verdict automatically. Set false to wait synchronously.",
    ),
  title: z.string().describe("Finding title"),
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
      "IDs of the session credentials used by the successful POC. Empty means the proof was unauthenticated. Non-empty IDs must exist in Available Credentials.",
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
      `Set true when the proof needs the session you signed in to with the browser tools (SSO, MFA, rotating cookies). The POC then runs with ${BROWSER_COOKIE_ENV} set to the browser's current Cookie header for the target, read at run time. Send it yourself: curl -H "Cookie: $${BROWSER_COOKIE_ENV}", or a pocRequests header {"Cookie": "$${BROWSER_COOKIE_ENV}"}. Never paste cookie values into the POC`,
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
  assertCommandInScope(input.pocContent, ctx);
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

/** Best-effort cleanup through the resolved artifact capability. */
async function deleteArtifact(ctx: ToolContext, path: string): Promise<void> {
  try {
    await resolveArtifactFs(ctx).delete(path);
  } catch {
    /* best-effort */
  }
}

interface CandidateAttempt {
  at: string;
  decision: VerificationDecision;
  unavailableReason?: VerificationUnavailableReason;
  observation?: string;
  reasoning: string;
}

/** A claim the judge has not settled for publication, kept so a later verification settles the same claim. */
export interface FindingCandidate {
  candidateId: string;
  status: VerificationDecision;
  target: string;
  title: string;
  endpoint: string;
  vulnerabilityClass?: string;
  pocPath?: string;
  findingId?: string;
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

async function readCandidate(
  ctx: ToolContext,
  candidateId: string,
): Promise<FindingCandidate | undefined> {
  const read = await resolveArtifactFs(ctx).readRaw(
    candidatePath(ctx, candidateId),
  );
  return read.success
    ? (JSON.parse(read.content) as FindingCandidate)
    : undefined;
}

async function writeCandidate(
  ctx: ToolContext,
  candidate: FindingCandidate,
): Promise<void> {
  const path = candidatePath(ctx, candidate.candidateId);
  const write = await writeArtifact(
    ctx,
    path,
    JSON.stringify(candidate, null, 2),
    { mode: "overwrite" },
  );
  if (!write.success) throw new Error(write.error || `Failed to write ${path}`);
}

function candidateAttempt(judge: FindingJudgeResult): CandidateAttempt {
  return {
    at: new Date().toISOString(),
    decision: judge.decision,
    ...(judge.unavailableReason
      ? { unavailableReason: judge.unavailableReason }
      : {}),
    ...(judge.observation ? { observation: judge.observation } : {}),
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

const BACKGROUND_VALIDATION_GUIDANCE = `In this session, validation runs in the background by default. The initial jobId is only a receipt, not a confirmed finding. Continue independent work; the final acceptance, rejection, or failure is delivered automatically to you. Do not poll or finalize your response before receiving the verdict. Set background=false to wait synchronously.

`;

// Sessions that cannot run background jobs must not see the option at all:
// offering it and then rejecting it sends models into retry loops.
const documentVulnerabilitySyncInputSchema =
  documentVulnerabilityInputSchema.omit({ background: true });

export function documentVulnerability(ctx: ToolContext) {
  const backgroundSupported =
    Boolean(ctx.backgroundJobs) && !ctx.sandbox && !ctx.backends;
  return tool({
    description: `Document a CONFIRMED security vulnerability by providing your proof-of-concept script and finding details.

${backgroundSupported ? BACKGROUND_VALIDATION_GUIDANCE : ""}This tool handles the full vulnerability documentation lifecycle:
1. Creates and executes your POC script (bash, python, or javascript), or the HTTP requests you give in pocRequests
2. If the POC is syntactically invalid or fails (exit != 0), returns the failure output so you can revise pocContent and retry
3. Validates the finding with an automated judge to ensure the POC genuinely demonstrates the claimed vulnerability
4. If the judge rejects, returns rejection reasoning so you can address concerns and retry. If the judge could not settle the claim (verificationInconclusive), the claim is kept as an unverified candidate, not a finding: fix the stated cause and call again with its candidateId
5. Scores the finding with CVSS 4.0 (severity is determined automatically)
6. Deduplicates and persists the finding

CRITICAL RULES — READ BEFORE CALLING:
- ONLY call this for actual security vulnerabilities you have verified and can exploit
- Provide your POC script inline via pocContent — do NOT create it separately
- When the POC sends a URL as data (SSRF, open redirect, webhook), use pocType "http" with pocRequests. Script POCs are scanned for URLs, and every URL found in a script counts as a host it requests
- POC must exit 0 on success (vulnerability confirmed), non-zero on failure
- POC must print clear evidence of exploitation to stdout
- Fill the materiality checklist with the concrete exploit path, material security impact, affected non-public asset or abuse path, and why common false-positive traps do not apply
- When a finding spans multiple System members, populate attackPath with every hop in order; do not leave the chain only in the description or evidence
- When the assessment lists selected targets, set targetId to the one that owns the affected component, copied exactly
- credentialIds must list the exact session credential IDs used by the successful POC. Use an empty array when the proof was unauthenticated. Do not guess IDs.
- If you confirmed the issue in a browser session (SSO, MFA, an interactive login), set useBrowserSession and send "Cookie: $${BROWSER_COOKIE_ENV}" instead of re-implementing the login in the POC or pasting a cookie that may have rotated
- If the tool returns a POC failure or judge rejection, revise your approach and call again
- The pre-run syntax check covers only the submitted POC script itself. If your POC generates and runs other executables, declare them via generatedExecutableArtifacts so their emitted bytes are checked too; data files are never checked
- Do NOT use this for: positive observations, informational notes, testing limitations, or anything that is not an exploitable security vulnerability
- If you could not exploit a vulnerability, do NOT call this tool — mention it in your final response summary instead`,
    inputSchema: (backgroundSupported
      ? documentVulnerabilityInputSchema
      : documentVulnerabilitySyncInputSchema) as typeof documentVulnerabilityInputSchema,
    execute: async (input, { toolCallId }) => {
      if (
        input.background === false ||
        !backgroundSupported ||
        !ctx.backgroundJobs
      )
        return runDocumentVulnerability(ctx, input, toolCallId);
      try {
        return ctx.backgroundJobs.startTool(
          "document_vulnerability",
          redactSecretValues(input.title, ctx.secretValues),
          async (signal, jobId, output) => {
            const shell = new PerCommandShell({
              cwd: ctx.agentCwd,
              env: ctx.environmentVariables,
            });
            const abortSignal = ctx.abortSignal
              ? AbortSignal.any([signal, ctx.abortSignal])
              : signal;
            const result = await runDocumentVulnerability(
              { ...ctx, commandShell: shell, abortSignal },
              { ...input, pocName: `${jobId}-${slugify(input.pocName, 12)}` },
              toolCallId,
              output,
              jobId,
            ).finally(() => shell.dispose());
            const redacted = JSON.parse(
              redactSecretValues(JSON.stringify(result), ctx.secretValues),
            ) as typeof result;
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

async function runDocumentVulnerability(
  ctx: ToolContext,
  input: DocumentVulnerabilityInput,
  toolCallId: string,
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
  const candidateId =
    input.candidateId ??
    candidateIdFor(
      input.targetId ?? ctx.target ?? session.targets[0] ?? "",
      input,
    );

  let pocEnv: Record<string, string> | undefined;
  let pocSecrets: string[] | undefined;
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
    pocSecrets = browserSession.secrets;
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

  const reportPaths: string[] = [];
  let rawEvidencePath: string | undefined;
  let findingPersisted = false;
  let candidateKept = false;
  try {
    const candidate = input.candidateId
      ? await readCandidate(ctx, input.candidateId)
      : undefined;
    if (input.candidateId && !candidate) {
      return {
        success: false,
        error: `Unknown candidateId ${input.candidateId}`,
        message: `No unverified candidate ${input.candidateId} exists. Use the candidateId a previous inconclusive verification returned, or omit it.`,
      };
    }
    if (candidate?.findingId) {
      return {
        success: false,
        duplicate: true,
        candidateId,
        matchedFinding: candidate.findingId,
        message: `Candidate ${candidateId} is already confirmed as finding ${candidate.findingId}. Skipping.`,
      };
    }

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
        const matchTitle = quickCheck.matchedFinding?.title ?? "unknown";
        return {
          success: false,
          duplicate: true,
          matchType: quickCheck.matchType,
          matchedFinding: matchTitle,
          message: `Duplicate finding (${quickCheck.matchType}): already documented as "${matchTitle}". Skipping.`,
        };
      }
    }

    // Phase 1: Write & execute POC
    onProgress?.("Running proof of concept…");
    const pocResult = await executePoc(ctx, poc, pocEnv, pocSecrets);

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
        await cleanupPocFiles(ctx, filename);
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
      judgeResult = normalizeJudgeResult(
        await spawner.spawn<FindingJudgeResult>({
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
                  secretValues: [
                    ...(ctx.secretValues ?? []),
                    ...(pocSecrets ?? []),
                  ],
                }
              : {}),
          },
          parentBus: ctx.eventBus,
          subagentName: "Finding Judge",
          lifecycleInput: { title: input.title, endpoint: input.endpoint },
          parentSubagentId: ctx.subagentId,
          parentToolCallId: toolCallId,
        }),
      );
    } catch (err) {
      judgeResult = createJudgeFailureResult(err, ctx.model);
      log.warn("Agentic validation failed", {
        model: judgeResult.error?.model,
        type: judgeResult.error?.type,
        message: judgeResult.error?.message,
      });
    }

    const settledCandidate = (
      status: VerificationDecision,
      findingId?: string,
    ): FindingCandidate => ({
      candidateId,
      status,
      target: input.targetId ?? ctx.target ?? session.targets[0] ?? "",
      title: input.title,
      endpoint: input.endpoint,
      ...(input.vulnerabilityClass
        ? { vulnerabilityClass: input.vulnerabilityClass }
        : {}),
      ...(status === "inconclusive" ? { pocPath } : {}),
      ...(findingId ? { findingId } : {}),
      attempts: [...(candidate?.attempts ?? []), candidateAttempt(judgeResult)],
    });

    if (judgeResult.decision === "inconclusive") {
      // Keep the PoC and its output so a later verification can settle this claim.
      candidateKept = true;
      await writePocOutputSidecar(
        ctx,
        filename,
        stdout || "",
        stderr || "",
        exitCode ?? 0,
        input.pocDescription,
      );
      await writeCandidate(ctx, settledCandidate("inconclusive"));
      const unavailableReason = judgeResult.unavailableReason;
      return {
        success: false,
        verificationInconclusive: true,
        decision: judgeResult.decision,
        unavailableReason,
        candidateId,
        pocPath,
        judgeReasoning: judgeResult.reasoning,
        judgeConcerns: judgeResult.concerns,
        judgeConfidence: judgeResult.confidence,
        message: `Verification could not settle this claim (${unavailableReason}): ${judgeResult.reasoning}\nIt is kept as unverified candidate ${candidateId}, not a finding. Resolve the cause and call document_vulnerability again with candidateId "${candidateId}".`,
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
      !judgeResult.valid ||
      judgeResult.error ||
      (isVulnerability && !demonstratedImpact)
    ) {
      await cleanupPocFiles(ctx, filename);
      if (candidate) {
        await writeCandidate(ctx, settledCandidate(judgeResult.decision));
      }
      const reasons = [
        judgeResult.valid && !judgeResult.error
          ? `The evidence does not establish the claimed security impact. ${judgeResult.reasoning}`
          : judgeResult.reasoning,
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
    await writePocOutputSidecar(
      ctx,
      filename,
      stdout || "",
      stderr || "",
      exitCode ?? 0,
      input.pocDescription,
    );

    // Build structured evidence file links
    const evidenceFiles: EvidenceFileEntry[] = [];

    evidenceFiles.push({
      path: `pocs/${filename}.output.json`,
      type: "poc-output",
      description: `POC execution output for ${filename}`,
    });

    // Phase 3: CVSS 4.0 scoring
    const timestamp = new Date().toISOString();

    const outputDir = isVulnerability
      ? findingsRoot(ctx)
      : artifactPath(ctx, artifactsRoot(ctx), "informational");

    let evidenceForPrompt = materializedEvidence;

    if (materializedEvidence.length > EVIDENCE_FILE_THRESHOLD) {
      const evidenceFilename = `${timestamp.split("T")[0]}-${slugify(input.title, 40)}${jobId ? `-${jobId}` : ""}-evidence.txt`;
      const evidenceFilePath = artifactPath(ctx, outputDir, evidenceFilename);
      rawEvidencePath = evidenceFilePath;
      const evidenceWrite = await writeArtifact(
        ctx,
        evidenceFilePath,
        materializedEvidence,
        { mode: "overwrite" },
      );
      if (!evidenceWrite.success) {
        throw new Error(
          evidenceWrite.error || `Failed to write ${evidenceFilePath}`,
        );
      }
      evidenceForPrompt =
        materializedEvidence.substring(0, EVIDENCE_FILE_THRESHOLD) +
        `\n... [truncated — full output saved to ${evidenceFilename}]`;
      const pathPrefix = isVulnerability ? "findings" : "informational";
      evidenceFiles.push({
        path: `${pathPrefix}/${evidenceFilename}`,
        type: "raw-evidence",
        description: `Full evidence output (${materializedEvidence.length} bytes)`,
      });
    }

    let cvssResult: CVSSScorerResult = FALLBACK_CVSS;
    let cvssWarning: string | undefined;

    if (!isVulnerability) {
      cvssResult = {
        score: 0,
        severity: "LOW",
        vectorString: "",
        metrics: FALLBACK_CVSS.metrics,
        scoreType: "N/A",
        reasoning: `Classified as ${judgeResult.findingType} — CVSS scoring skipped.`,
        cwes: [],
      };
      cvssWarning = `Classified as ${judgeResult.findingType} — not scored.`;
    } else if (demonstratedImpact) {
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
    }

    ctx.abortSignal?.throwIfAborted();
    onProgress?.("Validation complete. Saving finding…");
    const severity =
      cvssResult.severity === "NONE" ? "LOW" : cvssResult.severity;
    const impact = demonstratedImpact
      ? `${demonstratedImpact.effect}${
          demonstratedImpact.prerequisites.length
            ? `\n\n**Prerequisites:**\n\n${demonstratedImpact.prerequisites.map((prerequisite) => `- ${prerequisite}`).join("\n")}`
            : ""
        }`
      : input.impact;

    // Phase 4: Build finding and register with dedup
    const finding: Finding = {
      title: input.title,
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
      ...(ctx.checkId && { checkId: ctx.checkId }),
      credentialIds,
    };

    if (isVulnerability && ctx.findingsRegistry) {
      const check = await ctx.findingsRegistry.register(finding);
      if (check.duplicate) {
        await cleanupPocFiles(ctx, filename);
        const matchTitle = check.matchedFinding?.title ?? "unknown";
        return {
          success: false,
          duplicate: true,
          matchType: check.matchType,
          matchedFinding: matchTitle,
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
        score: cvssResult.score,
        severity: cvssResult.severity,
        vectorString: cvssWarning ? "" : cvssResult.vectorString,
        metrics: cvssResult.metrics,
        scoreType: cvssResult.scoreType,
        reasoning: cvssResult.reasoning,
      },
      judge: {
        decision: judgeResult.decision,
        observation: judgeResult.observation,
        valid: judgeResult.valid,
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

    const findingId = `${timestamp.split("T")[0]}-${slugify(finding.title, 50)}${jobId ? `-${jobId}` : ""}`;
    const jsonFilename = `${findingId}.json`;
    const mdFilename = `${findingId}.md`;
    const jsonPath = artifactPath(ctx, outputDir, jsonFilename);
    const mdPath = artifactPath(ctx, outputDir, mdFilename);

    try {
      reportPaths.push(jsonPath, mdPath);
      const jsonWrite = await writeArtifact(
        ctx,
        jsonPath,
        JSON.stringify(findingWithMeta, null, 2),
        { mode: "overwrite" },
      );
      if (!jsonWrite.success) {
        throw new Error(jsonWrite.error || `Failed to write ${jsonPath}`);
      }

      const cvssSection = cvssWarning
        ? `## CVSS 4.0 Assessment

**Warning:** ${cvssWarning}

**Score:** ${cvssResult.score} / 10.0 (${cvssResult.severity})
**Score Type:** ${cvssResult.scoreType}`
        : `## CVSS 4.0 Assessment

**Score:** ${cvssResult.score} / 10.0 (${cvssResult.severity})
**Vector:** \`${cvssResult.vectorString}\`
**Score Type:** ${cvssResult.scoreType}

**Reasoning:** ${cvssResult.reasoning}`;

      const cweSection = cvssResult.cwes?.length
        ? `## CWE Classification

${cvssResult.cwes.map((cwe) => `- **${cwe.id}**${hasCanonicalName(cwe) ? `: ${cwe.name}` : ""} — ${cwe.reasoning}`).join("\n")}`
        : "";

      const hasLargeEvidence = finding.evidenceFiles?.some(
        (ef) => ef.type === "raw-evidence",
      );
      const evidenceSection = hasLargeEvidence
        ? `## Evidence

\`\`\`
${finding.evidence.substring(0, 5_000)}
\`\`\`

> Full evidence output: see evidence files below`
        : `## Evidence

\`\`\`
${finding.evidence}
\`\`\``;

      const evidenceFilesSection = finding.evidenceFiles?.length
        ? `## Evidence Files

${finding.evidenceFiles.map((ef) => `- **[${ef.type}]** \`${ef.path}\` — ${ef.description}`).join("\n")}`
        : "";

      const headerLines = [
        `**Severity:** ${cvssWarning ? `${finding.severity} (estimated)` : finding.severity}`,
        `**CVSS 4.0 Score:** ${cvssWarning ? "N/A" : `${cvssResult.score} (${cvssResult.severity})`}`,
        ...(cvssWarning ? [] : [`**Vector:** \`${cvssResult.vectorString}\``]),
        `**Target:** ${session.targets[0]}`,
        `**Endpoint:** ${finding.endpoint}`,
        `**Date:** ${timestamp}`,
        `**Session:** ${session.id}`,
      ];

      const impactSection = demonstratedImpact
        ? `**Verified effect:** ${finding.impact}`
        : finding.impact;

      const markdown = `# ${finding.title}

${headerLines.join("  \n")}

## Description

${finding.description}

## Impact

${impactSection}

${cvssSection}

${cweSection ? `${cweSection}\n\n` : ""}${evidenceSection}

${evidenceFilesSection ? `${evidenceFilesSection}\n\n` : ""}## POC

Path: \`${finding.pocPath}\`

## Remediation

${finding.remediation}

${finding.references ? `## References\n\n${finding.references}` : ""}

---

*This finding was automatically documented by the Pensar penetration testing agent.*
`;

      const mdWrite = await writeArtifact(ctx, mdPath, markdown, {
        mode: "overwrite",
      });
      if (!mdWrite.success) {
        throw new Error(mdWrite.error || `Failed to write ${mdPath}`);
      }

      if (isVulnerability) {
        const summaryPath = artifactPath(
          ctx,
          artifactsRoot(ctx),
          "findings-summary.md",
        );
        const cweTag = cvssResult.cwes?.length
          ? ` (${cvssResult.cwes.map((c) => c.id).join(", ")})`
          : "";
        const cvssTag = cvssWarning
          ? "(estimated)"
          : `(CVSS ${cvssResult.score})`;
        const summaryEntry = `- [${finding.severity}] ${cvssTag}${cweTag} ${finding.title} - \`findings/${mdFilename}\`\n`;

        await updateSummary(summaryPath, async () => {
          const header = `# Findings Summary\n\n**Target:** ${session.targets[0]}  \n**Session:** ${session.id}\n\n## All Findings\n\n`;
          const summaryWrite = await appendArtifactSummary(
            ctx,
            summaryPath,
            header,
            summaryEntry,
          );
          if (!summaryWrite.success) {
            log.warn("Failed to update findings-summary.md", {
              error: summaryWrite.error,
              sessionId: session.id,
            });
          }
        });
      }
    } catch (writeError: unknown) {
      if (isVulnerability && ctx.findingsRegistry) {
        await ctx.findingsRegistry.unregister(finding);
      }
      throw writeError;
    }

    findingPersisted = true;
    if (candidate) {
      await writeCandidate(ctx, settledCandidate("confirmed", findingId));
    }
    if (isVulnerability) {
      ctx.documentedFindingTitles?.add(finding.title.trim());
      if (finding.checkId) ctx.documentedFindingCheckIds?.add(finding.checkId);
    }
    const typeTag = isVulnerability
      ? finding.severity
      : judgeResult.findingType.toUpperCase();
    const resultMessage = cvssWarning
      ? `Finding documented: [${typeTag}] ${finding.title} (${cvssWarning})`
      : `Finding documented: [${typeTag}] ${finding.title}`;

    return {
      success: true,
      decision: judgeResult.decision,
      ...(candidate ? { candidateId } : {}),
      finding: findingWithMeta,
      filepath: mdPath,
      message: resultMessage,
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
    if (jobId && !findingPersisted && !candidateKept) {
      // Cancellation stops validation, but must not abort removal of its owned artifacts.
      const cleanupCtx = { ...ctx, abortSignal: undefined };
      for (const reportPath of reportPaths)
        await deleteArtifact(cleanupCtx, reportPath);
      await cleanupPocFiles(cleanupCtx, preparePoc(poc).filename);
      if (rawEvidencePath) await deleteArtifact(cleanupCtx, rawEvidencePath);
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
 * Writes the POC through the backend, then executes it through
 * the resolved command backend, preserving the owned execution location.
 */
async function executePoc(
  ctx: ToolContext,
  input: ScriptPocInput,
  envVars?: Record<string, string>,
  secrets?: string[],
): Promise<PocExecResult> {
  const { filename, pocContent } = preparePoc(input);
  const pocPath = artifactPath(ctx, pocsRoot(ctx), filename);

  const written = await writeArtifact(ctx, pocPath, pocContent, {
    mode: "overwrite",
    ...(!isRealSandbox(ctx) ? { permissions: 0o755 } : {}),
  });
  if (!written.success) {
    throw new Error(written.error || `Failed to write PoC ${pocPath}`);
  }
  let executionPath = pocPath;
  if (!ctx.backends && ctx.sandbox) {
    executionPath = stagedPocPath(ctx, filename);
    const staged = await resolveBackends(ctx).fs.write(
      executionPath,
      pocContent,
      { mode: "overwrite" },
    );
    if (!staged.success)
      throw new Error(staged.error || `Failed to stage PoC ${executionPath}`);
  }

  // Check the executable's own staged bytes (the remote staged copy, not the
  // retained artifact, when execution is remote); invalid skips the run since
  // the same runner and dialect would fail identically. The retained local
  // PoC is read through the byte-capped artifact owner because it may live
  // outside a confined helper workspace; staged copies and declared artifacts
  // use the workspace backend that owns them.
  const syntaxCheck = await checkScriptSyntax(ctx, {
    language: input.pocType,
    runner: POC_RUNNERS[input.pocType],
    scriptPath: executionPath,
    abortSignal: ctx.abortSignal,
    fs:
      executionPath === pocPath
        ? resolveArtifactFs(ctx, {
            maxTextFileBytes: SCRIPT_SYNTAX_CHECK_MAX_BYTES,
          })
        : undefined,
  });
  if (syntaxCheck.status === "invalid") {
    await deleteArtifact(ctx, pocPath);
    if (executionPath !== pocPath)
      await resolveBackends(ctx).fs.delete(executionPath);
    return { success: false, filename, syntaxCheck };
  }

  const ran = await runPocScript(
    ctx,
    POC_RUNNERS[input.pocType],
    executionPath,
    60,
    envVars,
  );
  const exitCode = ran.exitCode;
  // Output is returned to the model and persisted with the finding.
  const stdout = redactSecretValues(ran.stdout, secrets);
  const stderr = redactSecretValues(ran.stderr, secrets);

  if (exitCode !== 0) {
    await deleteArtifact(ctx, pocPath);
    if (executionPath !== pocPath)
      await resolveBackends(ctx).fs.delete(executionPath);
    return { success: false, filename, stdout, stderr, exitCode, syntaxCheck };
  }

  return { success: true, filename, stdout, stderr, exitCode, syntaxCheck };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async function cleanupPocFiles(
  ctx: ToolContext,
  filename: string,
): Promise<void> {
  const dir = pocsRoot(ctx);
  await deleteArtifact(ctx, artifactPath(ctx, dir, filename));
  await deleteArtifact(ctx, artifactPath(ctx, dir, `${filename}.output.json`));
  if (!ctx.backends && ctx.sandbox) {
    const path = stagedPocPath(ctx, filename);
    await resolveBackends(ctx).fs.delete(path);
  }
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
  const warnings: string[] = [];

  // Only validate shell scripts (bash) for now
  // Python and JavaScript have their own portable runtimes
  if (pocType !== "bash") {
    return warnings;
  }

  // Check for grep -P or grep -oP (Perl regex - not portable)
  // Match -P anywhere after grep (e.g., -P, -oP, -Po, grep -i -P, etc.)
  if (
    /grep\s+.*?-[a-zA-Z]*P[a-zA-Z]*\b/.test(content) ||
    /grep\s+.*?--perl-regexp\b/.test(content)
  ) {
    warnings.push(
      "Non-portable: grep -P or grep -oP (Perl regex) detected. Use grep -E (extended regex) or grep -o instead for macOS/BusyBox compatibility.",
    );
  }

  // Check for bare bc usage (not installed in sandbox)
  // Match bc as a standalone command (piped, standalone, or in command substitution)
  if (
    /(\|\s*bc\b|^\s*bc\b|\$\(\s*bc\b|`\s*bc\b)/m.test(content) &&
    !/which\s+bc|command\s+-v\s+bc/.test(content)
  ) {
    warnings.push(
      "Non-portable: bc command detected but not installed in sandbox. Use $(( )) shell arithmetic, awk, or python3 -c instead.",
    );
  }

  // Check for GNU stat with -c flag (with word boundary to avoid matching netstat, vmstat, etc.)
  if (/\bstat\s+-c/.test(content)) {
    warnings.push(
      "Non-portable: stat -c is GNU-specific. Use stat -f on BSD/macOS or portable alternatives.",
    );
  }

  // Check for GNU date with --rfc-3339 or similar (with word boundary to avoid matching update, etc.)
  if (/\bdate\s+--[a-z]/.test(content)) {
    warnings.push(
      "Non-portable: GNU date long options (--rfc-3339, etc.) may not work on BSD/macOS. Use date with standard format strings instead.",
    );
  }

  // Check for seq without command check
  if (
    /\bseq\b/.test(content) &&
    !/which\s+seq|command\s+-v\s+seq/.test(content)
  ) {
    warnings.push(
      "Potentially non-portable: seq may not be available. Consider using for i in $(seq ...) with a fallback or brace expansion {1..N}.",
    );
  }

  return warnings;
}

function preparePoc(input: {
  pocName: string;
  pocType: PocType;
  pocContent: string;
  pocDescription: string;
}): { filename: string; pocContent: string } {
  const sanitizedName = sanitizeFilename(input.pocName);
  const filename = `poc_${sanitizedName}${POC_EXTENSIONS[input.pocType]}`;

  let pocContent = input.pocContent.trim();

  // Validate portability before preparing the script
  const portabilityWarnings = validatePocPortability(pocContent, input.pocType);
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
): Promise<void> {
  const outputPath = artifactPath(
    ctx,
    pocsRoot(ctx),
    `${filename}.output.json`,
  );

  const result = await writeArtifact(
    ctx,
    outputPath,
    JSON.stringify(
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
    ),
    { mode: "overwrite" },
  );
  if (!result.success) {
    log.warn("Failed to write PoC output sidecar", {
      error: result.error,
      filename,
    });
  }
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
