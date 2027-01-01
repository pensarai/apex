// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

export type { AgentEventMap } from "../eventBus";
// ---------------------------------------------------------------------------
// Event Bus
// ---------------------------------------------------------------------------
export { AgentEventBus } from "../eventBus";
export {
  type AgentInbox,
  type DeliveryMode,
  type DrainMode,
  drainMode,
  type InboundMessage,
  type InboundOrigin,
  isDeliverable,
  type SubagentOutcome,
  toModelMessage,
} from "./inbox";
export { inboxFor } from "./inProcessInbox";
export { closeDanglingToolCalls } from "./interruptedStepMessages";
export { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
export {
  createStepInterrupt,
  type StepInterrupt,
  type StepInterruptOptions,
} from "./stepInterrupt";
export { inProcessSubagentSpawner, type StopOutcome } from "./subagentSpawner";
/** Runtime marker for hosts that require Apex's externally graded finding policy. */
export const EXTERNAL_FINDING_POLICY_CAPABILITY = "v1" as const;
export type {
  AskUserQuestion,
  AskUserQuestionAnswer,
  AskUserQuestionsResult,
  BrowserClickResult,
  BrowserConsoleResult,
  BrowserEngine,
  BrowserEvaluateResult,
  BrowserFillResult,
  BrowserNavigateResult,
  BrowserScreenshotResult,
  BrowserStorageState,
  BrowserToolMode,
  CreateFileResult,
  ExecuteCommandResult,
  ReadFileResult,
  ReportedError,
  SandboxExecuteOptions,
  SandboxExecutionResult,
  SandboxType,
  ShellExecuteResult,
  ToolContext,
  ToolName,
  UnifiedSandbox,
} from "../tools";
// ---------------------------------------------------------------------------
// Tools — re-exported via the tools barrel.
// ---------------------------------------------------------------------------
export {
  ALL_TOOL_NAMES,
  ASK_USER_QUESTIONS_TOOL_NAME,
  AskUserQuestionSchema,
  addMemory,
  assertCommandInScope,
  assertUrlInScope,
  BROWSER_TOOL_NAMES,
  checkpointState,
  checkSandboxPlaywright,
  completeAuthentication,
  createAllTools,
  createAttackSurfaceReport,
  createBrowserTools,
  createBrowserToolset,
  createEmailToolset,
  createFile,
  createReportErrorTool,
  createResponseTool,
  createSandboxBrowserTools,
  createTask,
  createToolsForNames,
  createWorkspaceApp,
  createWorkspaceDomain,
  createWorkspaceEndpoint,
  delegateAuth,
  documentApp,
  documentEndpoint,
  documentVulnerability,
  EMAIL_TOOL_NAMES,
  EMAIL_TOOL_NAMES_ACTIVE,
  ensureSandboxBrowser,
  ensureSandboxPlaywright,
  executeCommand,
  extractHostname,
  extractHostsFromCommand,
  getAllowedHosts,
  getMemory,
  getPage,
  grep,
  httpRequest,
  installSandboxPlaywright,
  isHostAllowed,
  listFiles,
  listMemories,
  listTasksTool,
  listToolRegistryNames,
  listWorkspaceApps,
  listWorkspaceDomains,
  listWorkspaceEndpoints,
  PentestReportedError,
  PerCommandShell,
  PLAN_MODE_TOOL_NAMES,
  PlaywrightMcpSession,
  parseStorageStateResult,
  REPORT_ERROR_TOOL_NAME,
  RESPONSE_TOOL_NAME,
  ReportErrorReasonSchema,
  readFile,
  readSkill,
  runAttackSurface,
  runPentestWorkflow,
  SandboxBrowserBackend,
  ScopeViolationError,
  SEND_EMAIL_TOOL_NAME,
  SKILL_TOOL_NAMES,
  SMS_LIST_MESSAGES_TOOL_NAME,
  SMS_TOOL_NAMES,
  SMS_TOOL_NAMES_ACTIVE,
  sessionHasSmsPasswordless,
  setHeadlessMode,
  setUserAgent,
  setViewportSize,
  spawnCodingAgent,
  spawnPentestAgent,
  spawnPentestSwarm,
  submitPlan,
  transformScriptToFunction,
  updateFile,
  updateTask,
  updateWorkspaceApp,
  updateWorkspaceEndpoint,
  webSearch,
  writePlan,
} from "../tools";
// ---------------------------------------------------------------------------
// System prompts
// ---------------------------------------------------------------------------
export {
  BASE_SYSTEM_PROMPT,
  type BaseSystemPromptOptions,
  buildBaseSystemPrompt,
  buildDefaultV2SystemPrompt,
  buildProvidedFilesSection,
  buildSessionWorkspaceSection,
} from "./prompt";
export type {
  CheckpointInput,
  InitRecord,
  StateCheckpoint,
  StepRecord,
  StepTraceWriterOpts,
  ToolOutputType,
  TraceRecord,
} from "./trace";
// ---------------------------------------------------------------------------
// Trace
// ---------------------------------------------------------------------------
export { StepTraceWriter } from "./trace";
export {
  type AgentHooks,
  type AgentMode,
  AgentModeSchema,
  ApexFindingObject,
  type CommandCancelHandle,
  type CreateAgentInput,
  type Finding,
  type FindingPolicy,
  type OffensiveSecurityAgentInput,
  type SpecializedAgentInput,
  type SystemPentestScope,
  type TurnCandidate,
  type TurnCandidateDecision,
  type TurnCandidateToolCall,
} from "./types";
