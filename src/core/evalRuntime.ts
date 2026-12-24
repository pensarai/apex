import pkg from "../../package.json";
import { AgentModeSchema, EXTERNAL_FINDING_POLICY_CAPABILITY } from "./harness";

/**
 * Stable runtime boundary for external evaluation hosts.
 * Keep host runners off deep internal paths so Apex refactors break here in
 * Apex CI rather than downstream controller builds.
 */
export const EVAL_RUNTIME_PROTOCOL_VERSION = "v1" as const;
export const EVAL_RUNTIME_MARKER_VERSION = "v1" as const;

export const EVAL_RUNTIME_CAPABILITIES = Object.freeze({
  protocolVersion: EVAL_RUNTIME_PROTOCOL_VERSION,
  externalFindingPolicy: EXTERNAL_FINDING_POLICY_CAPABILITY,
  agentModes: Object.freeze([...AgentModeSchema.options]),
  suppliedPentestTargets: false,
} as const);

export type EvalRuntimeCapabilities = typeof EVAL_RUNTIME_CAPABILITIES;

export interface EvalRuntimeMarkerInput {
  role: string;
  entrypoint: string;
  workflow?: string;
  buildMarker?: string;
  revision?: string;
  sourceDigest?: string;
}

export interface EvalRuntimeMarker {
  readonly schemaVersion: "eval-runtime-marker-v1";
  readonly markerVersion: typeof EVAL_RUNTIME_MARKER_VERSION;
  readonly protocolVersion: typeof EVAL_RUNTIME_PROTOCOL_VERSION;
  readonly packageName: string;
  readonly packageVersion: string;
  readonly buildMarker: string;
  readonly role: string;
  readonly entrypoint: string;
  readonly workflow: string | null;
  readonly revision: string | null;
  readonly sourceDigest: string | null;
  readonly capabilities: EvalRuntimeCapabilities;
}

/**
 * Emit an inert build and role marker before provider initialization so
 * external harnesses can verify which build and entrypoint loaded.
 */
export function createEvalRuntimeMarker(
  input: EvalRuntimeMarkerInput,
): EvalRuntimeMarker {
  const role = input.role.trim();
  const entrypoint = input.entrypoint.trim();
  if (!role) {
    throw new Error("Eval runtime marker requires a non-empty role");
  }
  if (!entrypoint) {
    throw new Error("Eval runtime marker requires a non-empty entrypoint");
  }
  const buildMarker =
    input.buildMarker?.trim() ||
    process.env.APEX_EVAL_BUILD_MARKER?.trim() ||
    `${pkg.name}@${pkg.version}`;

  return Object.freeze({
    schemaVersion: "eval-runtime-marker-v1" as const,
    markerVersion: EVAL_RUNTIME_MARKER_VERSION,
    protocolVersion: EVAL_RUNTIME_PROTOCOL_VERSION,
    packageName: pkg.name,
    packageVersion: pkg.version,
    buildMarker,
    role,
    entrypoint,
    workflow: input.workflow?.trim() || null,
    revision: input.revision?.trim() || null,
    sourceDigest: input.sourceDigest?.trim() || null,
    capabilities: EVAL_RUNTIME_CAPABILITIES,
  });
}

export {
  type CliNativeRolloutEvidenceResult,
  type RunWithCliNativeRolloutEvidenceInput,
  runWithCliNativeRolloutEvidence,
} from "../cli/native-rollout-evidence";
export {
  type HelperSandboxType,
  pentestHelperWorkspaceRoot,
} from "./agents/pentest/helperWorkspace";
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
} from "./harness";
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
