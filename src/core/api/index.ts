// The package's public API surface.
//
// Two consumers:
// 1. External programmatic users — should import from "./core/api" (this barrel).
// 2. src/cli.ts — uses dynamic per-feature imports
//    (await import("./core/api/<feature>")) so `bun build --splitting`
//    produces per-feature chunks. Routing those through this barrel would
//    eliminate the split. The lint rule for module barriers exempts this.

export type {
  CreateNativeRolloutEvidenceCaptureInput,
  NativeRolloutCaptureLimits,
  NativeRolloutCaptureReportV1,
  NativeRolloutEvidenceCapture,
  NativeRolloutEvidenceEnvelopeV1,
  NativeRolloutEvidenceSink,
  NativeRolloutModelContext,
} from "../ai";
export {
  createNativeRolloutEvidenceCapture,
  DEFAULT_NATIVE_ROLLOUT_CAPTURE_LIMITS,
} from "../ai";
export type {
  FindingPolicy,
  OffensiveSecurityAgentInput,
} from "../harness";
export { EXTERNAL_FINDING_POLICY_CAPABILITY } from "../harness";
export type {
  RunCheckpointStore,
  SessionEvidence,
} from "../runtime/runCheckpointStore";
export type { ContextReference, ContextStore } from "../runtime/runContext";
export type {
  ApprovalDecision,
  RecordedApproval,
  RunControlIntent,
  RunControlRecord,
  RunControlStore,
} from "../runtime/runControlStore";
export { inspectSessionEvidence } from "../runtime/runEvidence";
export type {
  RecordedModelAttempt,
  RecordedRetry,
  RunModelStore,
} from "../runtime/runModelStore";
export type { RecordedRunSpec, RunRecord, RunStore } from "../runtime/runStore";
export type {
  RecordedToolInput,
  RecordedToolOperation,
  RecordedToolPolicy,
  RunToolStore,
} from "../runtime/runToolStore";
export { openSqliteRunStore } from "../runtime/sqliteRunStore";
export type { SteerInput, SteerResult } from "../runtime/turnSteering";
export type {
  PentestWorkflowInput,
  PentestWorkflowResult,
} from "../workflows/pentest";
export type {
  AppDetail,
  ApplicationType,
  AppSummary,
  CreateAppInput,
  CreateEndpointInput,
  DeleteResult,
  EndpointDetail,
  EndpointSummary,
  EndpointTransport,
  EndpointType,
  ListAppsOptions,
  ListAppsPage,
  ListEndpointsFilters,
  ListEndpointsPage,
  SearchAppsOptions,
  SearchAppsResult,
  SearchEndpointsOptions,
  SearchEndpointsResult,
  UpdateAppInput,
  UpdateEndpointInput,
} from "./apps";
export {
  createApp,
  createEndpoint,
  deleteApp,
  deleteEndpoint,
  ENDPOINT_TRANSPORTS,
  getApp,
  getEndpoint,
  listApps,
  listAppsAll,
  listEndpoints,
  listEndpointsAll,
  searchApps,
  searchEndpoints,
  updateApp,
  updateEndpoint,
} from "./apps";
export type { AttackSurfaceInput } from "./attackSurface";
export { runAttackSurfaceAgent } from "./attackSurface";
export type { AuthenticationAgentInput } from "./authentication";
export { runAuthenticationAgent } from "./authentication";
export { runPentestAgent } from "./blackboxPentest";
export {
  getPensarApiUrl,
  getPensarConsoleUrl,
  getPensarGatewayUrl,
  PENSAR_API_BASE_URL,
  PENSAR_CONSOLE_BASE_URL,
} from "./constants";
export type {
  CreateDomainInput,
  DomainSummary,
  ListDomainsResult,
} from "./domains";
export { createDomain, listDomains } from "./domains";
export type {
  IncidentDetail,
  IncidentEventPage,
  IncidentListOptions,
  IncidentLogPage,
  IncidentPage,
  IncidentSummary,
} from "./incidents";
export {
  getIncident,
  getIncidentLogAttachment,
  listIncidentEvents,
  listIncidentLogs,
  listIncidents,
} from "./incidents";
export type {
  AgentLogEntry,
  AppliedRemediation,
  BulkUpdateIssuesInput,
  BulkUpdateIssuesResult,
  ClosedDisposition,
  CommentAuthor,
  CreateIssueInput,
  CreateIssueResult,
  DispatchPentestInput,
  DispatchPentestResult,
  FixDetail,
  FixSummary,
  IssueCommentPage,
  IssueCommentSummary,
  IssueDetail,
  IssueEvidence,
  IssueRetest,
  IssueSummary,
  LinkPullRequestResult,
  ListAgentLogsResult,
  ListTargetLogsResult,
  PentestStatus,
  PentestTargetStatus,
  PentestTargetSummary,
  PullRequestSummary,
  RefinedRemediation,
  Remediation,
  RemediationHandoff,
  RemediationSelfCheckEntry,
  RemediationSummary,
  RequestRemediationResult,
  RetestIssueResult,
  ScanDetail,
  ScanSummary,
  SearchAgentLogsResult,
  SearchTargetLogsResult,
  StaffIssueFields,
  UpdateIssueResult,
} from "./issues";
export {
  bulkUpdateIssues,
  CLOSED_DISPOSITIONS,
  createIssue,
  createIssueComment,
  dispatchPentest,
  getCurrentRemediation,
  getFix,
  getIssue,
  getIssueEvidence,
  getPentestReportDownload,
  getRemediation,
  getRemediationHandoff,
  getScan,
  linkPullRequest,
  listAgentLogs,
  listFixes,
  listIssueComments,
  listIssuePullRequests,
  listIssueRetests,
  listIssues,
  listPentestReports,
  listPentestTargets,
  listRemediations,
  listScans,
  listTargetLogs,
  pentestSchedules,
  refineRemediation,
  requestRemediation,
  retestIssue,
  searchAgentLogs,
  searchTargetLogs,
  updateIssue,
} from "./issues";
export type {
  KnowledgeCategory,
  KnowledgeEntry,
  KnowledgeInput,
  KnowledgeStatus,
} from "./knowledge";
export {
  archiveKnowledge,
  createKnowledge,
  getKnowledge,
  KNOWLEDGE_CATEGORIES,
  KNOWLEDGE_STATUSES,
  listKnowledge,
  updateKnowledge,
} from "./knowledge";
export { serveLocalRunWorker } from "./localWorker";
export type {
  OffensiveSecurityAgentClientInput,
  RunAgentResult,
} from "./offesecAgent";
export {
  createOffensiveSecurityAgentClient,
  runOffensiveSecurityAgent,
} from "./offesecAgent";
export type { PatchingAgentInput, PatchResult } from "./patching";
export { runPatchingAgent } from "./patching";
export type {
  RecordedRunAgentInput,
  RecordedRunOutcome,
  ResumeRecordedAgentInput,
} from "./recordedRun";
export {
  RunRecoveryBlockedError,
  resumeRecordedAgent,
  runRecordedAgent,
} from "./recordedRun";
export type {
  SiemAlertEvidence,
  SiemLogEvent,
  SiemLogSearch,
  SiemLogSearchQuery,
  SiemLogSearchResult,
  SiemTriageAgentInput,
  SiemTriageResult,
} from "./siemTriage";
export {
  runSiemTriageAgent,
  SiemTriageResultSchema,
  SiemTriageSeveritySchema,
  SiemTriageVerdictSchema,
} from "./siemTriage";
export { runTargetedPentestAgent } from "./targetedPentest";
export type {
  ThreatModelWorkflowInput,
  ThreatModelWorkflowResult,
} from "./threatModel";
export { runThreatModelWorkflow } from "./threatModel";
export type {
  AppTopology,
  TopologyListFilters,
  TopologyPage,
  TopologyRecordVersion,
} from "./topology";
export {
  createTopologyRecord,
  excludeTopologyRecord,
  getAppTopology,
  getTopologyRecord,
  listTopology,
  listTopologyVersions,
  restoreTopologyVersion,
  updateTopologyRecord,
} from "./topology";
export type {
  TrajectoryEvidenceFile,
  TrajectoryExportErrorCode,
  TrajectoryExportFile,
  TrajectoryExportInput,
  TrajectoryExportResult,
} from "./trajectoryExport";
export {
  exportTrajectoryBundle,
  TrajectoryExportError,
} from "./trajectoryExport";
export type {
  VulnerabilityReportAnswerKey,
  VulnerabilityReproductionAgentInput,
  VulnerabilityReproductionHandle,
  VulnerabilityReproductionResult,
} from "./vulnerabilityReproduction";
export {
  runVulnerabilityReproductionAgent,
  startVulnerabilityReproductionAgent,
  VulnerabilityReproductionResultSchema,
  VulnerabilityReproductionStepSchema,
  VulnerabilityReproductionVerdictSchema,
} from "./vulnerabilityReproduction";
