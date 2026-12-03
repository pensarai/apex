import {
  AgentModeSchema,
  EXTERNAL_FINDING_POLICY_CAPABILITY,
} from "./agents/offSecAgent";

/**
 * Stable runtime boundary for external evaluation hosts (such as Tartarus).
 * Keep host runners off deep internal paths so Apex refactors break here in
 * Apex CI rather than downstream controller builds.
 */
export const EVAL_RUNTIME_PROTOCOL_VERSION = "v1" as const;

export const EVAL_RUNTIME_CAPABILITIES = Object.freeze({
  protocolVersion: EVAL_RUNTIME_PROTOCOL_VERSION,
  externalFindingPolicy: EXTERNAL_FINDING_POLICY_CAPABILITY,
  agentModes: Object.freeze([...AgentModeSchema.options]),
  suppliedPentestTargets: false,
} as const);

export type EvalRuntimeCapabilities = typeof EVAL_RUNTIME_CAPABILITIES;

export {
  type CliNativeRolloutEvidenceResult,
  type RunWithCliNativeRolloutEvidenceInput,
  runWithCliNativeRolloutEvidence,
} from "../cli/native-rollout-evidence";
export {
  AgentEventBus,
  type AgentEventMap,
  type AgentMode,
  AgentModeSchema,
  ALL_TOOL_NAMES,
  type CreateAgentInput,
  type CreateFileResult,
  createFile,
  EXTERNAL_FINDING_POLICY_CAPABILITY,
  type ExecuteCommandResult,
  executeCommand,
  type FindingPolicy,
  type OffensiveSecurityAgentInput,
  type ReadFileResult,
  readFile,
  SKILL_TOOL_NAMES,
  type ToolContext,
  type UnifiedSandbox,
} from "./agents/offSecAgent";
export {
  type HelperSandboxType,
  pentestHelperWorkspaceRoot,
} from "./agents/specialized/pentest/helperWorkspace";
export {
  type AIAuthConfig,
  type AIModel,
  buildAuthConfig,
  type ReasoningSetting,
  validateReasoningSetting,
} from "./ai";
export {
  type PentestWorkflowInput,
  type PentestWorkflowResult,
  type RunAgentResult,
  runOffensiveSecurityAgent,
  runPentestAgent,
} from "./api";
export { resolveExplicitCliModel } from "./cli/model";
export {
  type CustomProviders,
  loadCustomProviders,
} from "./config/customProviders";
export { runWithAiPayloadCapture } from "./observability";
export {
  type ObservabilityRuntime,
  type ObservabilityShutdownResult,
  type StartObservabilityRuntimeOptions,
  startObservabilityRuntime,
} from "./observability/runtime";
export { type SessionConfig, type SessionInfo, sessions } from "./session";
export {
  createDaytonaExecutionSandbox,
  LocalBackends,
} from "./tools/backends";
