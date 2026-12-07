/** Execution backends, policies, and shared operation helpers. */

export type { DaytonaExecutionSandboxOptions } from "../daytonaSandbox";
export { createDaytonaExecutionSandbox } from "../daytonaSandbox";
export type { DesktopAction, DesktopBackend, DesktopResult } from "./desktop";
export {
  CAPS,
  deleteViaSandbox,
  maybeSaveFullOutput,
  normalizeExecuteCommandTimeout,
  readViaSandbox,
  redactSecretValues,
  resolveContained,
  writeViaSandbox,
} from "./helpers";
export { LocalBackends } from "./local";
export {
  type BackendName,
  defaultPolicy,
  type PolicyDecision,
  type ToolPolicy,
  type ToolPolicyCall,
  ToolPolicyDeniedError,
} from "./policy";
export { resolveBackends } from "./resolve";
export type {
  ApplyPatchResult,
  BrowserBackend,
  BrowserClickResult,
  BrowserConsoleResult,
  BrowserCookiesResult,
  BrowserEvaluateResult,
  BrowserFillResult,
  BrowserNavigateResult,
  BrowserScreenshotResult,
  BrowserSnapshotResult,
  CallbackBackend,
  CallbackHit,
  CallbackHits,
  CallbackHitsUnavailable,
  CallbackUnstoredPath,
  CallbackUnstoredReason,
  CommandBackend,
  CommandEvent,
  FilePatchResult,
  FsBackend,
  GitArgs,
  GitResult,
  GlobOpts,
  GlobResult,
  GrepQuery,
  GrepResult,
  HttpBackend,
  HttpMethod,
  HttpOpts,
  HttpRequest,
  HttpResponse,
  InboxBackend,
  ListFilesResult,
  ListOpts,
  RawReadResult,
  ReadFileResult,
  ReadOpts,
  RunOpts,
  ToolBackends,
  WriteMode,
  WriteResult,
} from "./types";
