/**
 * REST API client for the Pensar Issues API.
 *
 * Wraps the /{proxy+} endpoints exposed by the console's issues-api Lambda.
 * Auth is handled via Bearer token (WorkOS JWT) or API key, with an
 * X-Workspace-Id header for JWT auth.
 */

import { apiRequest } from "./apiClient";

// ── Types ────────────────────────────────────────────────────────────

export type PentestStatus =
  | "queued"
  | "running"
  | "paused"
  | "completed"
  | "incomplete"
  | "failed";

export type PentestTargetStatus =
  | "queued"
  | "inProgress"
  | "retrying"
  | "paused"
  | "resuming"
  | "completed"
  | "incomplete"
  | "error";

export interface ScanSummary {
  id: string;
  label: string;
  status: PentestStatus;
  failureCode?: string;
  scanType?: string;
  branch?: string;
  startedAt?: string;
  completedAt?: string;
}

export interface ScanDetail extends ScanSummary {
  workspaceId: string;
  workspaceName: string;
  errorMessage?: string;
  issuesFound: number;
  reportReady: boolean;
}

export interface PentestReportSummary {
  id: string;
  status: "generating" | "completed" | "failed" | "approved" | "signed";
  createdAt: string;
  completedAt: string | null;
  downloadPath: string | null;
}

export interface PentestReportDownload {
  url: string;
  filename: string;
  expiresAt: string;
}

/**
 * Close dispositions the API accepts. Mirrors the server's public vocabulary;
 * `other` is deliberately absent — the server rejects it.
 */
export const CLOSED_DISPOSITIONS = [
  "resolved",
  "duplicate",
  "wont-fix",
  "out-of-scope",
  "risk-accepted",
] as const;

export type ClosedDisposition = (typeof CLOSED_DISPOSITIONS)[number];

export interface IssueSummary {
  id: string;
  /** Human-facing label, e.g. `VULN-000123`. Null for issues created before labels existed. */
  issueLabel: string | null;
  title: string;
  severity: string;
  status: string;
  location: string;
  /** Console deep link for the issue. */
  url: string;
}

export interface IssuePoc {
  fileName: string;
  language: string | null;
  contents: string;
}

export interface IssueDetail {
  id: string;
  severity: string;
  status: string;
  url: string;
  label: string | null;
  title: string | null;
  description: string | null;
  severityLevel: number;
  location: string | null;
  startLine: number | null;
  endLine: number | null;
  cwe: string[];
  branch: string | null;
  cvss: {
    score: number;
    source: "severity-default" | "ai-override" | "user-override";
    scored?: boolean;
    assessment: {
      score: number;
      severity: "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
      scoreType: "CVSS-B" | "CVSS-BT" | "CVSS-BE" | "CVSS-BTE";
      vectorString: string;
      metrics: Record<string, string>;
    } | null;
    vector: string | null;
    metrics: Record<string, string> | null;
    reasoning: string | null;
    severityOverride: {
      severity: string;
      reason: string;
      setBy: string | null;
      setAt: string | null;
    } | null;
  } | null;
  application: { id: string; name: string } | null;
  endpoint: { id: string; url: string } | null;
  repository: {
    id: string;
    source: string;
    owner: string;
    name: string;
    url: string | null;
    defaultBranch: string;
  } | null;
  introducedBy: {
    commit: string | null;
    author: string | null;
    email: string | null;
    confidence: "high" | "medium" | "low" | null;
    at: string | null;
  } | null;
  pentestId: string | null;
  poc: Pick<IssuePoc, "fileName" | "contents"> | null;
  workspaceId: string;
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
  closedMethod: string | null;
  closedReason: string | null;
  closedComments: string | null;
  closedDisposition: ClosedDisposition | null;
  duplicateOf: string | null;
  /** The remediation version the customer applied; null when none is. */
  appliedRemediation: AppliedRemediation | null;
}

export interface AppliedRemediation {
  id: string;
  version: number;
  category: string;
  /** Only a retest verifies; a version named as deployed is applied, not verified. */
  verification: "verified" | "still_vulnerable" | "unverified";
  retestId: string | null;
}

export interface IssueEvidence {
  issueId: string;
  poc: IssuePoc | null;
  pocOutput: {
    stdout: string;
    stderr: string;
    exitCode: number;
    executedAt: string;
    truncated: boolean;
  } | null;
  steps: Array<{
    title: string;
    description: string;
    artifactIds?: string[];
    detail?: string;
    artifacts?: Array<Record<string, unknown>>;
  }> | null;
  artifacts: Array<Record<string, unknown>> | null;
  evidenceStatus: string | null;
  attackPath: Array<{
    application: { id: string; name: string } | null;
    host: string | null;
    relationship: string | null;
    notes: string | null;
  }> | null;
  codeSnippet: {
    repositoryId: string;
    path: string;
    startLine: number;
    endLine: number;
    commit: string;
    content: string;
    truncated: boolean;
  } | null;
  codeSnippetReason:
    | "no_repository"
    | "no_location"
    | "no_commit"
    | "no_access"
    | "file_not_found"
    | "unsupported_repository"
    | "invalid_line_range"
    | null;
}

export interface IssueRetest {
  id: string;
  status: "queued" | "in-progress" | "fixed" | "still-vulnerable" | "error";
  stillExists: boolean | null;
  confidence: "high" | "medium" | "low" | null;
  evidence: string | null;
  recommendation: string | null;
  error: string | null;
  /** The applied remediation version this retest verified. */
  remediationId: string | null;
  queuedAt?: string;
  startedAt?: string;
  completedAt?: string;
}

/** Who wrote a comment. Null when the author's user record is gone. */
export interface CommentAuthor {
  id: string;
  name: string | null;
  email: string;
  type: "user";
}

export interface IssueCommentSummary {
  id: string;
  issueId: string;
  /** Comment text as written; `@handle` mentions are left in place. */
  body: string;
  author: CommentAuthor | null;
  createdAt: string;
  /** Null if the comment has never been edited. */
  editedAt: string | null;
  /** Console deep link to the comment. */
  url: string;
}

export interface IssueCommentPage {
  comments: IssueCommentSummary[];
  pagination: {
    page: number;
    pageSize: number;
    totalRows: number;
    totalPages: number;
  };
}

export interface UpdateIssueResult {
  success: boolean;
  issue: {
    id: string;
    name: string;
    status: string;
    severity: string;
    userFlaggedFalsePositive: boolean;
    closedAt: string | null;
    closedReason: string | null;
    closedMethod?: string | null;
    closedComments?: string | null;
    closedDisposition?: ClosedDisposition | null;
    duplicateOf?: string | null;
  };
}

export interface RetestIssueResult {
  issueId: string;
  sessionId: string;
  status: "queued";
  message: string;
}

export interface PullRequestSummary {
  id: number;
  url: string;
  status: string;
  createMethod: string;
  /** The surface a customer last linked the PR through; null when Pensar opened or linked it. */
  linkedVia: "mcp" | "rest" | "cli" | "chat" | "console" | null;
  /** The remediation version the PR carries; merging it does not mark that version applied. */
  remediationId: string | null;
  createdAt: string;
}

export interface LinkPullRequestResult {
  success: boolean;
  created: boolean;
  pullRequest: PullRequestSummary;
  issue: {
    id: string;
    issueLabel: string | null;
    name: string | null;
    pullRequest: string;
  };
  /** The version the PR was linked to; null when the issue has no remediation. */
  remediation: { id: string; version: number } | null;
}

export interface FixSummary {
  id: string;
  /** Null when the fix row has no file path recorded. */
  filePath: string | null;
  /** Null for a patch written before remediation versions were recorded. */
  remediationId: string | null;
  version: number | null;
  category: string | null;
}

export interface FixDetail extends FixSummary {
  diff: string | null;
  explanation: string | null;
  issueId: string;
}

export interface RemediationSummary {
  id: string;
  issueId: string;
  version: number;
  previousVersionId: string | null;
  category: string;
  /** True for the version the issue's fixes hold now. */
  isCurrent: boolean;
  origin: "patching" | "chat" | "refine" | "recorded";
  /** The user who refined it or the operator who saved it in chat; null otherwise. */
  createdBy: string | null;
  createdAt: string;
}

export interface RemediationSelfCheckEntry {
  status: "passed" | "failed" | "not_run";
  reason?: string;
}

/** The lasting fix a temporary version recommends: advice, not a tracked remediation. */
export interface RemediationLongTermRecommendation {
  /** What to change and where, as markdown. */
  change: string;
  category: string;
  /** Why it was not done in this version. */
  reason: string;
}

export interface Remediation extends RemediationSummary {
  files: {
    fixId: string;
    filePath: string | null;
    diff: string | null;
    explanation: string | null;
  }[];
  /** Every file's diff as one patch that `git apply` accepts. */
  patch: string;
  baseSha: string | null;
  /** Reported by the patching agent, never verified. */
  selfCheck: {
    lint: RemediationSelfCheckEntry;
    tests: RemediationSelfCheckEntry;
    poc: RemediationSelfCheckEntry;
  } | null;
  /** Null when the version recommends no further change, or predates the field. */
  longTermRecommendation: RemediationLongTermRecommendation | null;
  pullRequestTitle: string | null;
  pullRequestBody: string | null;
  /** Hands this version to a coding agent, with the steps that link the result back. */
  prompt: string;
}

export interface RequestRemediationResult {
  issueId: string;
  jobId: string;
  status: "queued";
  message: string;
}

export interface RefinedRemediation extends RemediationSummary {
  fileCount: number;
}

export interface RemediationHandoff {
  /** Null when the issue has no remediation; the prompt still hands off the finding. */
  remediation: { id: string; version: number } | null;
  prompt: string;
}

export interface DispatchPentestResult {
  scanId: string;
  label: string;
  status: "queued";
  message: string;
}

/**
 * A pentest "target" is a single attack-surface endpoint exercised during a
 * pentest (a `scan_endpoints` row on the backend). Pentest execution logs are
 * persisted against the target rather than against any issue it produced, so
 * targets are the entry point for querying those logs.
 */
export interface PentestTargetSummary {
  id: string;
  url: string | null;
  applicationId: string;
  applicationName: string;
  status: PentestTargetStatus;
  failureCode?: string;
  attempt: number;
  startedAt?: string;
  completedAt?: string;
  error: string | null;
}

export interface AgentLogEntry {
  id: string;
  createdAt: string;
  level: string;
  role: string;
  message: string;
  metadata: Record<string, unknown> | null;
  service: string | null;
  subagent: string | null;
}

export interface ListAgentLogsResult {
  issueId: string;
  totalLogs: number;
  returnedLogs: number;
  logs: AgentLogEntry[];
}

export interface SearchAgentLogsResult {
  issueId: string;
  query: string;
  totalMatches: number;
  totalLogs?: number;
  contextLines?: number;
  matches: Array<{
    matchIndex: number;
    entries: Array<AgentLogEntry & { isMatch: boolean }>;
  }>;
}

export interface ListTargetLogsResult {
  targetId: string;
  totalLogs: number;
  returnedLogs: number;
  logs: AgentLogEntry[];
}

export interface SearchTargetLogsResult {
  targetId: string;
  query: string;
  totalMatches: number;
  totalLogs?: number;
  contextLines?: number;
  matches: Array<{
    matchIndex: number;
    entries: Array<AgentLogEntry & { isMatch: boolean }>;
  }>;
}

// ── API functions ────────────────────────────────────────────────────

export async function listScans(): Promise<ScanSummary[]> {
  return apiRequest<ScanSummary[]>("GET", "/pentests");
}

export async function getScan(scanId: string): Promise<ScanDetail> {
  return apiRequest<ScanDetail>("GET", `/pentests/${scanId}`);
}

export async function listPentestTargets(
  pentestId: string,
): Promise<PentestTargetSummary[]> {
  return apiRequest<PentestTargetSummary[]>(
    "GET",
    `/pentests/${pentestId}/targets`,
  );
}

export async function listPentestReports(
  pentestId: string,
): Promise<PentestReportSummary[]> {
  return apiRequest(
    "GET",
    `/pentests/${encodeURIComponent(pentestId)}/reports`,
  );
}

export async function getPentestReportDownload(
  pentestId: string,
  reportId: string,
): Promise<PentestReportDownload> {
  return apiRequest(
    "GET",
    `/pentests/${encodeURIComponent(pentestId)}/reports/${encodeURIComponent(reportId)}/download`,
  );
}

export interface DispatchPentestInput {
  forceNew?: boolean;
  allowRateLimitTesting?: boolean;
  rateLimitRps?: number;
  allowDestructiveActions?: boolean;
  branch?: string;
  scanLevel?: "priority" | "full";
  endpointIds?: string[];
  applicationIds?: string[];
  knowledgeEntryIds?: string[];
  customTest?: {
    /** The custom objectives. */
    brief: string;
    label?: string;
    applications: { applicationId: string; endpointIds?: string[] }[];
    relationships?: {
      fromApplicationId: string;
      toApplicationId: string;
      type: string;
      notes?: string;
      transport?: string;
      auth?: string;
      crossesTrustBoundary?: boolean;
    }[];
  };
}

export async function dispatchPentest(
  opts?: DispatchPentestInput,
): Promise<DispatchPentestResult> {
  return apiRequest<DispatchPentestResult>("POST", "/pentests", opts);
}

export async function listIssues(filters?: {
  scanId?: string;
  status?: string;
  severity?: string;
  branch?: string;
}): Promise<IssueSummary[]> {
  const params = new URLSearchParams();
  if (filters?.scanId) params.set("scanId", filters.scanId);
  if (filters?.status) params.set("status", filters.status);
  if (filters?.severity) params.set("severity", filters.severity);
  if (filters?.branch) params.set("branch", filters.branch);

  const qs = params.toString();
  const path = `/issues${qs ? `?${qs}` : ""}`;
  return apiRequest<IssueSummary[]>("GET", path);
}

export async function getIssue(issueId: string): Promise<IssueDetail> {
  return apiRequest<IssueDetail>("GET", `/issues/${issueId}`);
}

export async function getIssueEvidence(
  issueId: string,
): Promise<IssueEvidence> {
  return apiRequest<IssueEvidence>("GET", `/issues/${issueId}/evidence`);
}

export async function listIssueRetests(
  issueId: string,
): Promise<IssueRetest[]> {
  return apiRequest<IssueRetest[]>("GET", `/issues/${issueId}/retests`);
}

export async function updateIssue(
  issueId: string,
  data: {
    status?: "open" | "closed" | "false-positive" | "in-review";
    userFlaggedFalsePositive?: boolean;
    userFlaggedFalsePositiveReason?: string;
    closedReason?: string;
    closedComments?: string;
    closedDisposition?: ClosedDisposition;
    /** UUID or label of the original; sent only with the `duplicate` disposition. */
    duplicateOf?: string;
    /** Pensar staff only; other credentials get a 403. */
    name?: string;
    /** Pensar staff only; other credentials get a 403. */
    description?: string;
  } & StaffIssueFields,
): Promise<UpdateIssueResult> {
  return apiRequest<UpdateIssueResult>("PATCH", `/issues/${issueId}`, data);
}

/**
 * Technical finding fields only Pensar staff may write; other credentials get
 * a 403. The Console derives the CVSS score and severity from the metrics.
 */
export interface StaffIssueFields {
  cvss?: { vector: string } | { metrics: Record<string, string> };
  cweMapping?: string[];
  location?: string;
  startLineNumber?: number;
  endLineNumber?: number;
  branch?: string;
  /** Application UUID in the selected workspace. */
  application?: string;
  poc?: { fileName: string; contents: string };
  prTitle?: string;
  prDescription?: string;
  /** The evidence envelope: `{ status: "ready", steps: [...], generatedAt }`. */
  evidenceSteps?: unknown;
}

export interface CreateIssueInput extends StaffIssueFields {
  name: string;
  description: string;
  /** Turned into a severity-default CVSS when no `cvss` is sent. */
  severity?: "critical" | "high" | "medium" | "low";
  status?: "open" | "closed" | "false-positive" | "in-review";
  /** Endpoint UUID in the selected workspace; also sets the application. */
  endpointId?: string;
  /** A retry with the same key returns the finding the first call created. */
  idempotencyKey?: string;
}

export interface CreateIssueResult {
  success: boolean;
  /** False when a retry returned the finding an earlier call created. */
  created: boolean;
  issue: UpdateIssueResult["issue"] & { issueLabel: string | null };
}

/** Create a finding in the selected workspace. Pensar staff only. */
export async function createIssue(
  input: CreateIssueInput,
): Promise<CreateIssueResult> {
  return apiRequest<CreateIssueResult>("POST", "/issues", input);
}

export interface BulkUpdateIssuesInput {
  /** 1 to 500 UUIDs or labels in the selected workspace. */
  issueIds: string[];
  /** Required unless `application` is sent. */
  status?: "open" | "closed" | "false-positive" | "in-review";
  /** Application UUID in the selected workspace to link every issue to. */
  application?: string;
  closedDisposition?: ClosedDisposition;
  /** UUID or label of the original; sent only with the `duplicate` disposition. */
  duplicateOf?: string;
  closedReason?: string;
  closedComments?: string;
  /** Check permissions and report the changes without writing them. */
  dryRun?: boolean;
}

export interface BulkUpdateIssuesResult {
  dryRun: boolean;
  updated: {
    id: string;
    issueLabel: string | null;
    changes: { field: string; from?: unknown; to?: unknown }[];
  }[];
}

/** One status and one shared close record applied to every issue, in a single request. */
export async function bulkUpdateIssues(
  input: BulkUpdateIssuesInput,
): Promise<BulkUpdateIssuesResult> {
  return apiRequest<BulkUpdateIssuesResult>("PATCH", "/issues", input);
}

/**
 * The review thread on an issue, oldest first. Posting requires a user
 * credential — a workspace API key has no author to attribute a comment to.
 */
export async function listIssueComments(
  issueId: string,
  options?: { page?: number; pageSize?: number },
): Promise<IssueCommentPage> {
  const params = new URLSearchParams();
  if (options?.page) params.set("page", String(options.page));
  if (options?.pageSize) params.set("pageSize", String(options.pageSize));

  const qs = params.toString();
  return apiRequest<IssueCommentPage>(
    "GET",
    `/issues/${issueId}/comments${qs ? `?${qs}` : ""}`,
  );
}

export async function createIssueComment(
  issueId: string,
  body: string,
): Promise<IssueCommentSummary> {
  return apiRequest<IssueCommentSummary>(
    "POST",
    `/issues/${issueId}/comments`,
    { body },
  );
}

/**
 * The optional `remediationId` of retest, PR link and handoff. Absent selects
 * each call's own default; an empty id is refused, so a missing value is never
 * silently sent as no version.
 */
function remediationIdOption(options?: {
  remediationId?: string;
}): string | undefined {
  const id = options?.remediationId;
  if (id === undefined) return undefined;
  if (!id.trim()) {
    throw new Error(
      "remediationId is empty: pass a remediation version id, or leave remediationId out",
    );
  }
  return id;
}

/**
 * Queue a retest. `remediationId` names the remediation version you deployed:
 * Pensar records it as applied, and a passing retest verifies that version.
 * Without it the retest credits no version.
 */
export async function retestIssue(
  issueId: string,
  options?: { remediationId?: string },
): Promise<RetestIssueResult> {
  const remediationId = remediationIdOption(options);
  return apiRequest<RetestIssueResult>(
    "POST",
    `/issues/${issueId}/retest`,
    remediationId ? { remediationId } : undefined,
  );
}

/**
 * Link an externally opened pull request, and the remediation version it
 * applies, to an issue so Pensar tracks it. Without `remediationId` a newly
 * linked pull request records no version. Merging does not close the issue:
 * retest it once the fix is deployed. `issueId` accepts a UUID or a
 * `VULN-XXXXXX` label. Idempotent per (issue, url).
 */
export async function linkPullRequest(
  issueId: string,
  url: string,
  options?: { remediationId?: string },
): Promise<LinkPullRequestResult> {
  const remediationId = remediationIdOption(options);
  return apiRequest<LinkPullRequestResult>(
    "POST",
    `/issues/${issueId}/pull-requests`,
    remediationId ? { url, remediationId } : { url },
  );
}

export async function listIssuePullRequests(
  issueId: string,
): Promise<PullRequestSummary[]> {
  return apiRequest<PullRequestSummary[]>(
    "GET",
    `/issues/${issueId}/pull-requests`,
  );
}

export async function listFixes(issueId: string): Promise<FixSummary[]> {
  return apiRequest<FixSummary[]>("GET", `/issues/${issueId}/fixes`);
}

export async function getFix(fixId: string): Promise<FixDetail> {
  return apiRequest<FixDetail>("GET", `/fixes/${fixId}`);
}

/** An issue's remediation versions, newest first. */
export async function listRemediations(
  issueId: string,
): Promise<RemediationSummary[]> {
  return apiRequest<RemediationSummary[]>(
    "GET",
    `/issues/${issueId}/remediations`,
  );
}

/** Console servers released before `longTermRecommendation` omit it. */
async function readRemediation(path: string): Promise<Remediation> {
  const remediation = await apiRequest<
    Omit<Remediation, "longTermRecommendation"> &
      Partial<Pick<Remediation, "longTermRecommendation">>
  >("GET", path);
  return {
    ...remediation,
    longTermRecommendation: remediation.longTermRecommendation ?? null,
  };
}

export async function getRemediation(
  remediationId: string,
): Promise<Remediation> {
  return readRemediation(`/remediations/${remediationId}`);
}

export async function getCurrentRemediation(
  issueId: string,
): Promise<Remediation> {
  return readRemediation(`/issues/${issueId}/remediations/current`);
}

/**
 * Queue Pensar's patching agent to generate a new remediation, replacing the
 * current patch. Earlier versions stay readable.
 */
export async function requestRemediation(
  issueId: string,
): Promise<RequestRemediationResult> {
  return apiRequest<RequestRemediationResult>(
    "POST",
    `/issues/${issueId}/remediations`,
  );
}

/**
 * The prompt that hands an issue to a coding agent: the finding, the
 * remediation version (the current one unless `remediationId` names another),
 * and the steps that link the result back.
 */
export async function getRemediationHandoff(
  issueId: string,
  options?: { remediationId?: string },
): Promise<RemediationHandoff> {
  const remediationId = remediationIdOption(options);
  const query = remediationId
    ? `?${new URLSearchParams({ remediationId })}`
    : "";
  return apiRequest<RemediationHandoff>(
    "GET",
    `/issues/${issueId}/handoff${query}`,
  );
}

/**
 * Save `patch` as the issue's next version, attributed to you: a unified diff
 * covering every file the version changes, new ones included, as
 * `git -c core.quotePath=false diff --cached HEAD --no-renames` prints it once
 * they are staged. Refused with 409 when `remediationId` is no longer current, and with
 * 403 for a workspace API key.
 */
export async function refineRemediation(
  remediationId: string,
  patch: string,
): Promise<RefinedRemediation> {
  return apiRequest<RefinedRemediation>(
    "POST",
    `/remediations/${remediationId}/refinements`,
    { patch },
  );
}

export async function listAgentLogs(
  issueId: string,
  opts?: {
    level?: "debug" | "info" | "warn" | "error";
    role?: "assistant" | "user" | "system" | "tool-call" | "tool-result";
    limit?: number;
  },
): Promise<ListAgentLogsResult> {
  const params = new URLSearchParams();
  if (opts?.level) params.set("level", opts.level);
  if (opts?.role) params.set("role", opts.role);
  if (opts?.limit) params.set("limit", String(opts.limit));

  const qs = params.toString();
  const path = `/issues/${issueId}/logs${qs ? `?${qs}` : ""}`;
  return apiRequest<ListAgentLogsResult>("GET", path);
}

export async function searchAgentLogs(
  issueId: string,
  query: string,
  opts?: {
    level?: "debug" | "info" | "warn" | "error";
    role?: "assistant" | "user" | "system" | "tool-call" | "tool-result";
    contextLines?: number;
  },
): Promise<SearchAgentLogsResult> {
  return apiRequest<SearchAgentLogsResult>(
    "POST",
    `/issues/${issueId}/logs/search`,
    { query, ...opts },
  );
}

export async function listTargetLogs(
  targetId: string,
  opts?: {
    level?: "debug" | "info" | "warn" | "error";
    role?: "assistant" | "user" | "system" | "tool-call" | "tool-result";
    limit?: number;
  },
): Promise<ListTargetLogsResult> {
  const params = new URLSearchParams();
  if (opts?.level) params.set("level", opts.level);
  if (opts?.role) params.set("role", opts.role);
  if (opts?.limit) params.set("limit", String(opts.limit));

  const qs = params.toString();
  const path = `/targets/${targetId}/logs${qs ? `?${qs}` : ""}`;
  return apiRequest<ListTargetLogsResult>("GET", path);
}

export async function searchTargetLogs(
  targetId: string,
  query: string,
  opts?: {
    level?: "debug" | "info" | "warn" | "error";
    role?: "assistant" | "user" | "system" | "tool-call" | "tool-result";
    contextLines?: number;
  },
): Promise<SearchTargetLogsResult> {
  return apiRequest<SearchTargetLogsResult>(
    "POST",
    `/targets/${targetId}/logs/search`,
    { query, ...opts },
  );
}

export async function pentestSchedules(
  method: "GET" | "POST" | "PATCH" | "DELETE",
  id?: string,
  input?: unknown,
) {
  return apiRequest<unknown>(
    method,
    `/pentest-schedules${id ? `/${encodeURIComponent(id)}` : ""}`,
    input,
  );
}
