// Memory tools
export { addMemory } from "./addMemory";
export { applyPatch } from "./applyPatch";
// askUserQuestions schema/types — used by TUI for the question-prompt UX.
export {
  type AskUserQuestion,
  type AskUserQuestionAnswer,
  AskUserQuestionSchema,
  type AskUserQuestionsResult,
} from "./askUserQuestions";
// Core pentest tools
export { BackgroundJobs, pendingMessages } from "./backgroundJobs";
export {
  type BrowserHeaderPolicy,
  resolveBrowserHeaderPolicy,
} from "./browserHeaderRouting";
// Browser automation tools
export {
  BROWSER_TOOL_NAMES,
  type BrowserToolsetFactories,
  createBrowserToolset,
  createBrowserToolsetFactories,
} from "./browserTools";
// Out-of-band hits on host-owned test domains (the callbacks backend).
export { readCallbackHits } from "./callbackHits";
export {
  CallbackListenerRegistry,
  pollCallbackListener,
  startCallbackListener,
  stopCallbackListener,
} from "./callbackListener";
// Observability tools
export { checkpointState } from "./checkpointState";
// Repository cloning (connected repos only) — generalized attack surface
export { cloneRepository } from "./cloneRepository";
// Authentication tools
export { completeAuthentication } from "./completeAuthentication";
export { createAttackSurfaceReport } from "./createAttackSurfaceReport";
export { type CreateFileResult, createFile } from "./createFile";
// Task decomposition tools
export { createTask } from "./createTask";
export { delegateAuth } from "./delegateAuth";
export { deleteFile } from "./deleteFile";
// Attack surface / recon tools
export { documentApp } from "./documentApp";
export { documentEndpoint } from "./documentEndpoint";
export { documentVulnerability } from "./documentFinding";
export {
  documentBoundary,
  documentComponent,
  documentControl,
  documentFlow,
  documentThreat,
  mergeRecords,
  retireRecord,
  reviewTopology,
  updateRecord,
} from "./documentTopology";
// Email tools
export {
  createEmailToolset,
  EMAIL_TOOL_NAMES,
  SEND_EMAIL_TOOL_NAME,
} from "./email";
export { endpointAssetFileName } from "./endpointAssetFileName";
export { type ExecuteCommandResult, executeCommand } from "./executeCommand";
export { getMemory } from "./getMemory";
export { getPage } from "./getPage";
export { gitDiff } from "./gitDiff";
export { gitStatus } from "./gitStatus";
export { globFiles } from "./glob";
export { grep } from "./grep";
export { httpRequest } from "./httpRequest";
export { listFiles } from "./listFiles";
export { listMemories } from "./listMemories";
export { listPromptInjections } from "./listPromptInjections";
export { listTasksTool } from "./listTasks";
export {
  type ObservationRecord,
  observationSharingEnabled,
  readObservationBoard,
} from "./observations";
// Pure patch primitives — reused by the durable runtime's sandbox backend to
// run apex-faithful apply_patch orchestration worker-side (no format drift).
export {
  applyFileDiff,
  type EolAdaptation,
  PatchApplyError,
} from "./patchApply";
export { type ParsedFileDiff, parseUnifiedDiff } from "./patchParse";
// Per-command executor — one fresh process group per tool invocation.
export {
  PerCommandShell,
  readSandboxAgentEnv,
  type ShellExecuteOptions,
  type ShellExecuteResult,
} from "./perCommandShell";
// Playwright MCP browser session helpers.
export {
  type BrowserClickResult,
  type BrowserConsoleResult,
  type BrowserEngine,
  type BrowserEvaluateResult,
  type BrowserFillResult,
  type BrowserNavigateResult,
  type BrowserScreenshotResult,
  type BrowserStorageState,
  type BrowserToolMode,
  createBrowserTools,
  PlaywrightMcpSession,
  parseStorageStateResult,
  setHeadlessMode,
  setUserAgent,
  setViewportSize,
  transformScriptToFunction,
} from "./playwrightMcp";
export { profileCodebase } from "./profileCodebase";
// export { generateReport } from "./generateReport";
// Filesystem / search tools
export { queryWhiteboxCatalog } from "./queryWhiteboxCatalog";
export { type ReadFileResult, readFile } from "./readFile";
// Skill tools
export { readSkill } from "./readSkill";
// Terminal blocking-error tool — ends the run and surfaces a failure.
export {
  createReportErrorTool,
  PentestReportedError,
  REPORT_ERROR_TOOL_NAME,
  ReportErrorReasonSchema,
  type ReportedError,
} from "./reportError";
// Response (structured final-output) tool — used by sub-agents that emit
// validated result objects.
export { createResponseTool, RESPONSE_TOOL_NAME } from "./response";
// Orchestration tools
export { runAttackSurface } from "./runAttackSurface";
export { runCodeQuery } from "./runCodeQuery";
export { runPentestWorkflow } from "./runPentestWorkflow";
export { runWhiteboxScan } from "./runWhiteboxScan";
export type {
  SandboxExecuteOptions,
  SandboxExecutionResult,
  SandboxType,
  UnifiedSandbox,
} from "./sandbox";
// Sandbox Playwright helpers (check / install Playwright in a sandbox)
export {
  checkSandboxPlaywright,
  createSandboxBrowserTools,
  ensureSandboxBrowser,
  ensureSandboxPlaywright,
  installSandboxPlaywright,
  SandboxBrowserBackend,
} from "./sandboxPlaywright";
// Scope guard utilities
export {
  assertCommandInScope,
  assertUrlInScope,
  extractHostname,
  extractHostsFromCommand,
  getAllowedHosts,
  isHostAllowed,
  resolverSessionFromCtx,
  ScopeViolationError,
} from "./scopeGuard";
export {
  SMS_LIST_MESSAGES_TOOL_NAME,
  SMS_TOOL_NAMES,
  sessionHasSmsPasswordless,
  smsListMessages,
} from "./smsListMessages";
export { spawnAgent } from "./spawnAgent";
export { spawnCodingAgent } from "./spawnCodingAgent";
export { spawnPentestAgent } from "./spawnPentestAgent";
export { spawnPentestSwarm } from "./spawnPentestSwarm";
export { spawnReconAgent } from "./spawnReconAgent";
export { submitPlan } from "./submitPlan";
export type { ToolContext } from "./types";
export { updateFile } from "./updateFile";
export { updateTask } from "./updateTask";
// Web search tools (requires Pensar account)
export { webSearch } from "./webSearch";
export {
  createWhiteboxCandidate,
  listWhiteboxCandidates,
  updateWhiteboxCandidate,
} from "./whiteboxCandidates";
export {
  pollWhiteboxJob,
  readWhiteboxArtifact,
  startWhiteboxJob,
  stopWhiteboxJob,
} from "./whiteboxJobs";
// Authenticated Pensar workspace tools
export {
  createWorkspaceApp,
  createWorkspaceEndpoint,
  listWorkspaceApps,
  listWorkspaceEndpoints,
  updateWorkspaceApp,
  updateWorkspaceEndpoint,
} from "./workspaceApps";
export {
  createWorkspaceDomain,
  listWorkspaceDomains,
} from "./workspaceDomains";
// Plan mode tools
export { writePlan } from "./writePlan";

// ---------------------------------------------------------------------------
// Tool registry
// ---------------------------------------------------------------------------

import type { ToolSet } from "ai";
import { addMemory } from "./addMemory";
import { applyPatch } from "./applyPatch";
import {
  ASK_USER_QUESTIONS_TOOL_NAME,
  askUserQuestions,
} from "./askUserQuestions";
import { callbackDomains } from "./backends/callbacks";
import { commandJob } from "./backgroundJobs";
import {
  type BrowserToolsetFactories,
  type createBrowserToolset,
  createBrowserToolsetFactories,
} from "./browserTools";
import { readCallbackHits } from "./callbackHits";
import {
  pollCallbackListener,
  startCallbackListener,
  stopCallbackListener,
} from "./callbackListener";
import { checkpointState } from "./checkpointState";
import { cloneRepository } from "./cloneRepository";
import { completeAuthentication } from "./completeAuthentication";
import { computerUse, hasDesktop } from "./computerUse";
import { createAttackSurfaceReport } from "./createAttackSurfaceReport";
import { createFile } from "./createFile";
import { createTask } from "./createTask";
import { delegateAuth } from "./delegateAuth";
import { deleteFile } from "./deleteFile";
import { documentApp } from "./documentApp";
import { documentEndpoint } from "./documentEndpoint";
import { documentVulnerability } from "./documentFinding";
import {
  documentBoundary,
  documentComponent,
  documentControl,
  documentFlow,
  documentThreat,
  mergeRecords,
  retireRecord,
  reviewTopology,
  updateRecord,
} from "./documentTopology";
import {
  emailGetAttachments,
  emailGetMessage,
  emailListInboxes,
  emailListMessages,
  emailMarkRead,
  emailSearchMessages,
  sendEmail,
} from "./email";
import { readEvidence } from "./evidenceRefs";
import { executeCommand } from "./executeCommand";
import { getMemory } from "./getMemory";
import { getPage } from "./getPage";
import { gitDiff } from "./gitDiff";
import { gitStatus } from "./gitStatus";
import { globFiles } from "./glob";
import { grep } from "./grep";
import { httpRequest } from "./httpRequest";
import { listFiles } from "./listFiles";
import { listMemories } from "./listMemories";
import { listPromptInjections } from "./listPromptInjections";
import { listTasksTool } from "./listTasks";
import type { ApexToolset, ToolMetadata } from "./metadata";
import {
  observationSharingEnabled,
  readObservations,
  shareObservation,
} from "./observations";
import { profileCodebase } from "./profileCodebase";
// import { generateReport } from "./generateReport";
import { queryWhiteboxCatalog } from "./queryWhiteboxCatalog";
import { readFile } from "./readFile";
import { readSkill } from "./readSkill";
import { runAttackSurface } from "./runAttackSurface";
import { runCodeQuery } from "./runCodeQuery";
import { runPentestWorkflow } from "./runPentestWorkflow";
import { runWhiteboxScan } from "./runWhiteboxScan";
import { sendMessage } from "./sendMessage";
import { listSessions } from "./sessions/listSessions";
import { readSession } from "./sessions/readSession";
import { searchSessions } from "./sessions/searchSessions";
import { smsListMessages } from "./smsListMessages";
import { spawnAgent } from "./spawnAgent";
import { spawnCodingAgent } from "./spawnCodingAgent";
import { spawnPentestAgent } from "./spawnPentestAgent";
import { spawnPentestSwarm } from "./spawnPentestSwarm";
import { spawnReconAgent } from "./spawnReconAgent";
import { stopAgent } from "./stopAgent";
import { submitPlan } from "./submitPlan";
import type { ToolContext } from "./types";
import { updateFile } from "./updateFile";
import { updateTask } from "./updateTask";
import { webSearch } from "./webSearch";
import {
  createWhiteboxCandidate,
  listWhiteboxCandidates,
  updateWhiteboxCandidate,
} from "./whiteboxCandidates";
import {
  pollWhiteboxJob,
  readWhiteboxArtifact,
  startWhiteboxJob,
  stopWhiteboxJob,
} from "./whiteboxJobs";
import {
  createWorkspaceApp,
  createWorkspaceEndpoint,
  listWorkspaceApps,
  listWorkspaceEndpoints,
  updateWorkspaceApp,
  updateWorkspaceEndpoint,
} from "./workspaceApps";
import {
  createWorkspaceDomain,
  listWorkspaceDomains,
} from "./workspaceDomains";
import { writePlan } from "./writePlan";

export { ASK_USER_QUESTIONS_TOOL_NAME } from "./askUserQuestions";

/**
 * Canonical ordered tool registry: entry order is the provider schema order
 * and must match the historical `createAllTools` layout. Browser members
 * share one group state per construction call; each member's tool is built
 * individually, so an unselected sibling is never constructed.
 */
export type ToolFactoryEntry = ToolMetadata<ApexToolset> & {
  name: string;
  factory?: (ctx: ToolContext) => unknown;
  /** Group provider for member tools that share construction state. */
  group?: (ctx: ToolContext) => Record<string, () => unknown>;
  member?: string;
  /** When false the factory is never invoked (conditional availability). */
  available?: (ctx: ToolContext) => boolean;
};

function browserEntry<
  N extends string & keyof BrowserToolsetFactories,
  M extends Omit<ToolMetadata<ApexToolset>, "toolset" | "needs">,
>(name: N, metadata: M) {
  return {
    name,
    group: createBrowserToolsetFactories,
    member: name,
    toolset: "browser",
    needs: ["browser"],
    ...metadata,
  } as const;
}

export const TOOL_REGISTRY = [
  // Browser automation tools (8 tools from Playwright MCP)
  browserEntry("browser_navigate", { effect: "sandbox" }),
  browserEntry("browser_snapshot", { effect: "read" }),
  browserEntry("browser_screenshot", { effect: "read" }),
  browserEntry("browser_click", { effect: "sandbox" }),
  browserEntry("browser_fill", { effect: "sandbox", sensitive: true }),
  browserEntry("browser_evaluate", { effect: "sandbox", sensitive: true }),
  browserEntry("browser_console", { effect: "read" }),
  browserEntry("browser_get_cookies", { effect: "read", sensitive: true }),
  {
    name: "computer_use",
    factory: computerUse,
    available: hasDesktop,
    effect: "sandbox",
    sensitive: true,
    toolset: "desktop",
  },

  // Core pentest tools
  {
    name: "execute_command",
    factory: executeCommand,
    effect: "sandbox",
    toolset: "shell",
    needs: ["sandbox"],
  },
  {
    name: "command_job",
    factory: commandJob,
    available: (ctx: ToolContext) =>
      !!ctx.backgroundJobs || !!ctx.backends?.backgroundCommand,
    effect: "sandbox",
    toolset: "shell",
    needs: ["sandbox"],
  },
  {
    name: "http_request",
    factory: httpRequest,
    effect: "sandbox",
    toolset: "http",
    needs: ["network"],
  },
  {
    name: "document_vulnerability",
    factory: documentVulnerability,
    effect: "write",
    toolset: "findings",
    needs: ["sandbox"],
  },

  // Filesystem / search tools
  {
    name: "read_file",
    factory: readFile,
    effect: "read",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "list_files",
    factory: listFiles,
    effect: "read",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "glob",
    factory: globFiles,
    effect: "read",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "grep",
    factory: grep,
    effect: "read",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "profile_codebase",
    factory: profileCodebase,
    effect: "sandbox",
    toolset: "whitebox",
    needs: ["sandbox"],
  },
  {
    name: "query_whitebox_catalog",
    factory: queryWhiteboxCatalog,
    effect: "read",
    toolset: "whitebox",
  },
  {
    name: "run_code_query",
    factory: runCodeQuery,
    effect: "sandbox",
    toolset: "whitebox",
    needs: ["sandbox"],
  },
  {
    name: "create_file",
    factory: createFile,
    effect: "sandbox",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "update_file",
    factory: updateFile,
    effect: "sandbox",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "delete_file",
    factory: deleteFile,
    effect: "destructive",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "apply_patch",
    factory: applyPatch,
    effect: "sandbox",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "git_status",
    factory: gitStatus,
    effect: "read",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "git_diff",
    factory: gitDiff,
    effect: "read",
    toolset: "files",
    needs: ["sandbox"],
  },
  {
    name: "clone_repository",
    factory: cloneRepository,
    effect: "sandbox",
    sensitive: true,
    toolset: "files",
    needs: ["sandbox", "network"],
  },

  // Attack surface / recon tools
  {
    name: "document_app",
    factory: documentApp,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "document_boundary",
    factory: documentBoundary,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "document_component",
    factory: documentComponent,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "document_flow",
    factory: documentFlow,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "review_topology",
    factory: reviewTopology,
    effect: "read",
    toolset: "recon",
  },
  {
    name: "retire_record",
    factory: retireRecord,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "merge_records",
    factory: mergeRecords,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "update_record",
    factory: updateRecord,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "document_control",
    factory: documentControl,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "document_threat",
    factory: documentThreat,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "document_endpoint",
    factory: documentEndpoint,
    effect: "write",
    toolset: "recon",
  },
  {
    name: "list_workspace_domains",
    factory: listWorkspaceDomains,
    effect: "read",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "create_workspace_domain",
    factory: createWorkspaceDomain,
    effect: "write",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "list_workspace_apps",
    factory: listWorkspaceApps,
    effect: "read",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "create_workspace_app",
    factory: createWorkspaceApp,
    effect: "write",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "update_workspace_app",
    factory: updateWorkspaceApp,
    effect: "write",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "list_workspace_endpoints",
    factory: listWorkspaceEndpoints,
    effect: "read",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "create_workspace_endpoint",
    factory: createWorkspaceEndpoint,
    effect: "write",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "update_workspace_endpoint",
    factory: updateWorkspaceEndpoint,
    effect: "write",
    toolset: "workspace",
    needs: ["network"],
  },
  {
    name: "delegate_to_auth_subagent",
    factory: delegateAuth,
    effect: "sandbox",
    sensitive: true,
    toolset: "auth",
    needs: ["network"],
  },
  {
    name: "create_attack_surface_report",
    factory: createAttackSurfaceReport,
    effect: "write",
    toolset: "reporting",
  },

  // Authentication tools
  {
    name: "complete_authentication",
    factory: completeAuthentication,
    effect: "sandbox",
    sensitive: true,
    toolset: "auth",
  },

  // Orchestration tools
  {
    name: "run_attack_surface",
    factory: runAttackSurface,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "spawn_pentest_swarm",
    factory: spawnPentestSwarm,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "spawn_pentest_agent",
    factory: spawnPentestAgent,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "spawn_coding_agent",
    factory: spawnCodingAgent,
    effect: "sandbox",
    toolset: "orchestration",
  },
  {
    name: "spawn_recon_agent",
    factory: spawnReconAgent,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "spawn_agent",
    factory: spawnAgent,
    effect: "write",
    toolset: "orchestration",
    available: (ctx: ToolContext) => Boolean(ctx.spawnableAgents?.length),
  },
  {
    name: "send_message",
    factory: sendMessage,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "stop_agent",
    factory: stopAgent,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "run_pentest_workflow",
    factory: runPentestWorkflow,
    effect: "write",
    toolset: "orchestration",
  },
  {
    name: "run_whitebox_scan",
    factory: runWhiteboxScan,
    effect: "sandbox",
    toolset: "whitebox",
    needs: ["sandbox"],
  },
  {
    name: "create_whitebox_candidate",
    factory: createWhiteboxCandidate,
    effect: "write",
    toolset: "whitebox",
  },
  {
    name: "update_whitebox_candidate",
    factory: updateWhiteboxCandidate,
    effect: "write",
    toolset: "whitebox",
  },
  {
    name: "list_whitebox_candidates",
    factory: listWhiteboxCandidates,
    effect: "read",
    toolset: "whitebox",
  },
  {
    name: "start_whitebox_job",
    factory: startWhiteboxJob,
    effect: "sandbox",
    toolset: "whitebox",
    needs: ["sandbox"],
  },
  {
    name: "poll_whitebox_job",
    factory: pollWhiteboxJob,
    effect: "read",
    toolset: "whitebox",
    needs: ["sandbox"],
  },
  {
    name: "stop_whitebox_job",
    factory: stopWhiteboxJob,
    effect: "sandbox",
    toolset: "whitebox",
    needs: ["sandbox"],
  },
  {
    name: "read_whitebox_artifact",
    factory: readWhiteboxArtifact,
    effect: "read",
    toolset: "whitebox",
    needs: ["sandbox"],
  },

  // A host-owned callback domain replaces the local listener: one callback
  // mechanism per session, never both.
  {
    name: "start_callback_listener",
    factory: startCallbackListener,
    available: (ctx) => callbackDomains(ctx).length === 0,
    effect: "sandbox",
    toolset: "callbacks",
    needs: ["network"],
  },
  {
    name: "poll_callback_listener",
    factory: pollCallbackListener,
    available: (ctx) => callbackDomains(ctx).length === 0,
    effect: "read",
    sensitive: true,
    toolset: "callbacks",
    needs: ["network"],
  },
  {
    name: "stop_callback_listener",
    factory: stopCallbackListener,
    available: (ctx) => callbackDomains(ctx).length === 0,
    effect: "sandbox",
    toolset: "callbacks",
    needs: ["network"],
  },
  {
    name: "read_callback_hits",
    factory: readCallbackHits,
    available: (ctx) => callbackDomains(ctx).length > 0,
    effect: "read",
    sensitive: true,
    toolset: "callbacks",
    needs: ["network"],
  },

  // Memory tools (persistent cross-session knowledge)
  {
    name: "add_memory",
    factory: addMemory,
    effect: "write",
    toolset: "memory",
  },
  {
    name: "list_memories",
    factory: listMemories,
    effect: "read",
    toolset: "memory",
  },
  {
    name: "get_memory",
    factory: getMemory,
    effect: "read",
    toolset: "memory",
  },

  // Prompt-injection test catalog (safe metadata only; no raw payloads)
  {
    name: "list_prompt_injections",
    factory: listPromptInjections,
    effect: "read",
    toolset: "recon",
  },

  // Email tools (inbox + outbound — gated at activeTools level by base class)
  {
    name: "email_list_inboxes",
    factory: emailListInboxes,
    effect: "read",
    toolset: "messaging",
    needs: ["network"],
  },
  {
    name: "email_list_messages",
    factory: emailListMessages,
    effect: "read",
    sensitive: true,
    toolset: "messaging",
    needs: ["network"],
  },
  {
    name: "email_get_message",
    factory: emailGetMessage,
    effect: "read",
    sensitive: true,
    toolset: "messaging",
    needs: ["network"],
  },
  {
    name: "email_search_messages",
    factory: emailSearchMessages,
    effect: "read",
    sensitive: true,
    toolset: "messaging",
    needs: ["network"],
  },
  {
    name: "email_get_attachments",
    factory: emailGetAttachments,
    effect: "read",
    sensitive: true,
    toolset: "messaging",
    needs: ["network"],
  },
  {
    name: "email_mark_read",
    factory: emailMarkRead,
    effect: "write",
    toolset: "messaging",
    needs: ["network"],
  },
  {
    name: "send_email",
    factory: sendEmail,
    effect: "write",
    toolset: "messaging",
    needs: ["network"],
  },

  // Inbound SMS list (gated at activeTools level when no Mobile OTP cred)
  {
    name: "sms_list_messages",
    factory: smsListMessages,
    effect: "read",
    sensitive: true,
    toolset: "messaging",
    needs: ["network"],
  },

  // Web search tools (requires Pensar account)
  {
    name: "web_search",
    factory: webSearch,
    effect: "read",
    toolset: "web",
    needs: ["network"],
  },
  {
    name: "get_page",
    factory: getPage,
    effect: "read",
    toolset: "web",
    needs: ["network"],
  },

  // Skill tools (conditional — only when registry is provided)
  {
    name: "read_skill",
    factory: readSkill,
    available: (ctx) => Boolean(ctx.skillsRegistry),
    effect: "read",
    toolset: "skills",
  },

  {
    name: ASK_USER_QUESTIONS_TOOL_NAME,
    factory: askUserQuestions,
    effect: "input",
    toolset: "interaction",
  },

  // Observability tools (conditional — only when trace writer is provided)
  {
    name: "checkpoint_state",
    factory: checkpointState,
    available: (ctx) => Boolean(ctx.traceWriter),
    effect: "sandbox",
    toolset: "observability",
  },

  // Observations shared across one assessment's agents
  {
    name: "share_observation",
    factory: shareObservation,
    available: ({ session, subagentSpawner }) =>
      observationSharingEnabled(session, subagentSpawner?.sharesSessionRoot),
    effect: "write",
    sensitive: true,
    toolset: "planning",
  },
  {
    name: "read_observations",
    factory: readObservations,
    available: ({ session, subagentSpawner }) =>
      observationSharingEnabled(session, subagentSpawner?.sharesSessionRoot),
    effect: "read",
    sensitive: true,
    toolset: "planning",
  },
  {
    name: "read_evidence",
    factory: readEvidence,
    effect: "read",
    sensitive: true,
    toolset: "planning",
  },

  // Task decomposition tools (conditional — only when tasksDir is configured)
  {
    name: "create_task",
    factory: createTask,
    available: (ctx) => Boolean(ctx.tasksDir),
    effect: "sandbox",
    toolset: "planning",
  },
  {
    name: "update_task",
    factory: updateTask,
    available: (ctx) => Boolean(ctx.tasksDir),
    effect: "sandbox",
    toolset: "planning",
  },
  {
    name: "list_tasks",
    factory: listTasksTool,
    available: (ctx) => Boolean(ctx.tasksDir),
    effect: "read",
    toolset: "planning",
  },

  // Plan mode tools
  {
    name: "write_plan",
    factory: writePlan,
    effect: "sandbox",
    toolset: "planning",
  },
  {
    name: "submit_plan",
    factory: submitPlan,
    effect: "input",
    toolset: "planning",
  },

  // Sessions in the run's tree (the sessions backend)
  {
    name: "list_sessions",
    factory: listSessions,
    effect: "read",
    toolset: "sessions",
  },
  {
    name: "read_session",
    factory: readSession,
    effect: "read",
    toolset: "sessions",
  },
  {
    name: "search_sessions",
    factory: searchSessions,
    effect: "read",
    toolset: "sessions",
  },
] as const satisfies readonly ToolFactoryEntry[];

/** Registry order is the canonical schema order; grouped factories appear once per member. */
const REGISTRY_VIEW: readonly ToolFactoryEntry[] = TOOL_REGISTRY;

export function listToolRegistryNames(ctx: ToolContext): string[] {
  return REGISTRY_VIEW.filter((entry) =>
    entry.available ? entry.available(ctx) : true,
  ).map((entry) => entry.name);
}

/** Per-entry tool type: direct factories keep their ReturnType; group members resolve through the group. */
type ToolOf<E extends ToolFactoryEntry> = E extends {
  group: (ctx: ToolContext) => infer G;
  member: infer M;
}
  ? G extends Record<string, () => unknown>
    ? M extends keyof G
      ? ReturnType<G[M]>
      : never
    : never
  : E extends { factory: (ctx: ToolContext) => infer T }
    ? T
    : never;

type RegistryEntry = (typeof TOOL_REGISTRY)[number];

type EntryName<E> = E extends { name: infer N extends string } ? N : never;

/** Unconditional entries: always present with their factory's tool type. */
type UnconditionalTools = {
  [E in Exclude<
    RegistryEntry,
    { available: (ctx: ToolContext) => boolean }
  > as EntryName<E>]: ToolOf<E>;
};

/**
 * Full catalog record. Conditional entries are optional keys, matching the
 * parent's conditional spreads; the browser block comes from the compat
 * wrapper's inferred record so it stays assignable to the baseline shape.
 */
export type AllToolsRecord = Omit<
  UnconditionalTools,
  keyof ReturnType<typeof createBrowserToolset>
> &
  ReturnType<typeof createBrowserToolset> &
  Partial<{
    [E in Extract<
      RegistryEntry,
      { available: (ctx: ToolContext) => boolean }
    > as EntryName<E>]: ToolOf<E>;
  }>;

export function createAllTools(ctx: ToolContext): AllToolsRecord {
  return createToolsForNames(ctx, undefined) as AllToolsRecord;
}

/**
 * Construct only the requested tools, in registry order; duplicates and
 * unknown names are ignored, unavailable entries are never constructed, and
 * DefineOwnProperty keeps prototype-shaped names own keys.
 */
export function createToolsForNames(
  ctx: ToolContext,
  requested: readonly string[] | undefined,
): ToolSet {
  const groupCache = new Map<
    (ctx: ToolContext) => Record<string, () => unknown>,
    Record<string, () => unknown>
  >();
  const wanted = requested ? new Set(requested) : null;
  const tools: Record<string, unknown> = {};
  for (const entry of REGISTRY_VIEW) {
    if (wanted && !wanted.has(entry.name)) continue;
    if (entry.available && !entry.available(ctx)) continue;
    const tool = entry.group
      ? memberTool(groupCache, entry.group, ctx, entry.member ?? entry.name)
      : entry.factory?.(ctx);
    if (tool !== undefined) {
      Object.defineProperty(tools, entry.name, {
        value: tool,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return tools as ToolSet;
}

function memberTool(
  groupCache: Map<
    (ctx: ToolContext) => Record<string, () => unknown>,
    Record<string, () => unknown>
  >,
  group: (ctx: ToolContext) => Record<string, () => unknown>,
  ctx: ToolContext,
  member: string,
): ToolSet[string] | undefined {
  let members = groupCache.get(group);
  if (!members) {
    members = group(ctx);
    groupCache.set(group, members);
  }
  // Same boundary leap as createToolsForNames' closing `tools as ToolSet`:
  // registered group members construct provider tools, loosely typed above.
  return members[member]?.() as ToolSet[string] | undefined;
}

/** Union of all registered tool names (finite literal union). */
export type ToolName = RegistryEntry["name"];

function namesWhere(predicate: (entry: RegistryEntry) => boolean): ToolName[] {
  return TOOL_REGISTRY.filter(predicate).map((entry) => entry.name);
}

function isMutation(entry: RegistryEntry): boolean {
  return entry.effect === "write" || entry.effect === "destructive";
}

export const WORKSPACE_TOOL_NAMES: readonly ToolName[] = namesWhere(
  (entry) => entry.toolset === "workspace",
);

/**
 * Subset of {@link WORKSPACE_TOOL_NAMES} that mutate the connected Console
 * workspace. Gated more strictly than the read-only `list_*` tools: only an
 * explicit mutation request may expose them (see `filterWorkspaceToolsForRun`).
 */
export const WORKSPACE_WRITE_TOOL_NAMES: readonly ToolName[] = namesWhere(
  (entry) => entry.toolset === "workspace" && isMutation(entry),
);

/** All tool names as a runtime array (useful for "give me everything"). */
export const ALL_TOOL_NAMES: ToolName[] = [
  // Browser automation
  "browser_navigate",
  "browser_snapshot",
  "browser_screenshot",
  "browser_click",
  "browser_fill",
  "browser_evaluate",
  "browser_console",
  "browser_get_cookies",
  "computer_use",
  // Core pentest
  "execute_command",
  "command_job",
  "http_request",
  "document_vulnerability",
  // Filesystem / search
  "read_file",
  "list_files",
  "glob",
  "grep",
  "profile_codebase",
  "query_whitebox_catalog",
  "run_code_query",
  "create_file",
  "update_file",
  "delete_file",
  "apply_patch",
  "git_status",
  "git_diff",
  "clone_repository",
  "document_app",
  "document_boundary",
  "document_component",
  "document_flow",
  "review_topology",
  "retire_record",
  "merge_records",
  "update_record",
  "document_control",
  "document_threat",
  "document_endpoint",
  ...WORKSPACE_TOOL_NAMES,
  "delegate_to_auth_subagent",
  "create_attack_surface_report",
  "complete_authentication",
  "run_attack_surface",
  "spawn_pentest_swarm",
  "spawn_pentest_agent",
  "spawn_coding_agent",
  "spawn_recon_agent",
  "send_message",
  "stop_agent",
  "run_pentest_workflow",
  "run_whitebox_scan",
  "create_whitebox_candidate",
  "update_whitebox_candidate",
  "list_whitebox_candidates",
  "start_whitebox_job",
  "poll_whitebox_job",
  "stop_whitebox_job",
  "read_whitebox_artifact",
  "start_callback_listener",
  "poll_callback_listener",
  "stop_callback_listener",
  "read_callback_hits",
  // "generate_report",
  // Memory
  "add_memory",
  "list_memories",
  "get_memory",
  // Prompt-injection testing
  "list_prompt_injections",
  // Email
  "email_list_inboxes",
  "email_list_messages",
  "email_get_message",
  "email_search_messages",
  "email_get_attachments",
  "email_mark_read",
  "send_email",
  "sms_list_messages",
  // Web search (requires Pensar account)
  "web_search",
  "get_page",
  // Observability
  "checkpoint_state",
  // Shared observations
  "share_observation",
  "read_observations",
  "read_evidence",
  // Task decomposition
  "create_task",
  "update_task",
  "list_tasks",
  // Plan mode
  "write_plan",
  "submit_plan",
  // Sessions in the run's tree
  "list_sessions",
  "read_session",
  "search_sessions",
  ASK_USER_QUESTIONS_TOOL_NAME,
];

// Plan mode reads, probes the target and keeps the plan; it never records
// results, edits files or touches the workspace.
const PLAN_MODE_PROBE_TOOLSETS: ReadonlySet<ApexToolset> = new Set([
  "browser",
  "shell",
  "http",
  "auth",
  "planning",
]);
const PLAN_MODE_DENIED_TOOLSETS: ReadonlySet<ApexToolset> = new Set([
  "workspace",
  "callbacks",
  "skills",
  "sessions",
]);
// Historical exceptions the effect rule alone would decide the other way.
const PLAN_MODE_OVERRIDES: Partial<Record<ToolName, boolean>> = {
  add_memory: true,
  review_topology: false,
};

function allowedInPlanMode(entry: RegistryEntry): boolean {
  const override = PLAN_MODE_OVERRIDES[entry.name];
  if (override !== undefined) return override;
  if (PLAN_MODE_DENIED_TOOLSETS.has(entry.toolset)) return false;
  if (entry.effect === "read") return true;
  return PLAN_MODE_PROBE_TOOLSETS.has(entry.toolset) && !isMutation(entry);
}

/** Tool names available in plan mode, in registry order. */
export const PLAN_MODE_TOOL_NAMES: ToolName[] = namesWhere(allowedInPlanMode);

/** Skill tool names — conditionally included when a skills registry is provided. */
export const SKILL_TOOL_NAMES = ["read_skill"] as const;

export { CLI_OPERATOR_TOOL_NAMES } from "./cliOperatorTools";
/** Email inbox tool names — filtered out by the base class when no inboxes are configured. */
export { EMAIL_TOOL_NAMES as EMAIL_TOOL_NAMES_ACTIVE } from "./email";

/** SMS list tool names — filtered out by the base class when no Mobile OTP credential is present. */
export { SMS_TOOL_NAMES as SMS_TOOL_NAMES_ACTIVE } from "./smsListMessages";
