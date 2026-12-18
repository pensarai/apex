export type {
  AgentHarness,
  AIModel,
  AIModelProvider,
  CacheMetrics,
  ContextCompaction,
  GenerateObjectOpts,
  ModelInfo,
  ModelInputModality,
  NormalizedStepUsage,
  OpenAIReasoningEffort,
  StreamResponseOpts,
  ThinkingEffort,
  UsageCallback,
  UsageCallbackContext,
  UsageRecorder,
  UsageStepContext,
} from "./ai";
export {
  buildReasoningProviderOptions,
  DEFAULT_OPENAI_REASONING_EFFORT,
  generateObjectResponse,
  getContextWindow,
  getOpenAIReasoningEfforts,
  modelRequiresReasoning,
  modelRequiresThinking,
  modelSupportsAdaptiveThinking,
  modelSupportsImages,
  modelSupportsOpenAIReasoning,
  modelSupportsThinking,
  modelSupportsToolResultImages,
  normalizeOpenAIReasoningEffort,
  normalizeStepUsage,
  onUsage,
  runWithStepContext,
  streamResponse,
} from "./ai";
export { compactedHistoryNotice } from "./compactionPrompts";
export { classifyModelError, type ModelErrorKind } from "./errorStatus";
export { IncompleteModelStreamError } from "./incompleteModelStream";
export type {
  InferenceAttempt,
  InferenceRecorder,
  ModelRetryDecision,
  ObservedModelToolCall,
} from "./inference-attempt";
export {
  getInferenceRecorder,
  InferenceAttemptSchema,
  parseInferenceAttempt,
  runWithInferenceRecorder,
} from "./inference-attempt";
export {
  addRecentModelId,
  getRecentModels,
  MAX_RECENT_MODELS,
} from "./model-history";
export {
  type ModelFallbackOptions,
  restoreModelFallback,
  withModelFallback,
} from "./modelFallback";
export type {
  AgentToolProtocol,
  AgentToolProtocolPreference,
  ModelRuntimeProfile,
} from "./modelRuntime";
export { resolveModelRuntimeProfile } from "./modelRuntime";
export { ModelStreamDrainError } from "./modelStreamDrain";
export {
  AVAILABLE_MODELS,
  getClaudeCapabilities,
  getMaxOutputTokens,
  getModelInfo,
} from "./models";
export type {
  CreateNativeRolloutEvidenceCaptureInput,
  NativeRolloutCaptureLimits,
  NativeRolloutCaptureReportV1,
  NativeRolloutEvidenceCapture,
  NativeRolloutEvidenceEnvelopeV1,
  NativeRolloutEvidenceSink,
  NativeRolloutModelContext,
} from "./native-rollout-evidence";
export {
  createNativeRolloutEvidenceCapture,
  DEFAULT_NATIVE_ROLLOUT_CAPTURE_LIMITS,
  runWithNativeRolloutSession,
  serializeNativeRolloutEvidence,
  stringifyCanonicalJson,
  toJsonValue,
} from "./native-rollout-evidence";
export {
  getModelSettings,
  getReasoningCapabilities,
  getReasoningChoices,
  REASONING_SETTINGS,
  type ReasoningCapabilities,
  type ReasoningEffort,
  type ReasoningSetting,
  resolveReasoningSetting,
  validateReasoningSetting,
} from "./reasoning";
export type { AIAuthConfig } from "./utils";
export { buildAuthConfig } from "./utils";
