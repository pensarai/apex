import { AsyncLocalStorage, AsyncResource } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { ReadableStream as NodeReadableStream } from "node:stream/web";
import { setTimeout as delay } from "node:timers/promises";
import type { AnthropicMessagesModelId } from "@ai-sdk/anthropic/internal";
import type { OpenAIChatModelId } from "@ai-sdk/openai/internal";
import type {
  LanguageModelV3,
  LanguageModelV3StreamPart,
  LanguageModelV3Usage,
} from "@ai-sdk/provider";
import {
  APICallError,
  type FinishReason,
  generateText,
  type LanguageModelMiddleware,
  type LanguageModelUsage,
  type ModelMessage,
  NoOutputGeneratedError,
  Output,
  type ProviderMetadata,
  RetryError,
  type StepResult,
  type StopCondition,
  type StreamTextOnFinishCallback,
  type StreamTextOnStepFinishCallback,
  type StreamTextResult,
  stepCountIs,
  streamText,
  type TextStreamPart,
  type ToolChoice,
  type ToolSet,
  wrapLanguageModel,
} from "ai";
import type { z } from "zod";
import {
  type CustomProviders,
  parseCustomModelId,
  resolveCustomModel,
} from "../config/customProviders";
import { type HoonifyModel, resolveHoonifyModel } from "../hoonify";
import { newAttemptId } from "../id/id";
import { createLogger } from "../logger/structured";
import {
  type AiTelemetryOperation,
  createAiTelemetrySettings,
  createGenerationSpanTracker,
  type GenerationSpanTracker,
  withModelCallDiagnostics,
} from "../observability";
import { type OllamaCatalog, resolveOllamaModel } from "../ollama";
import { RunPersistenceError } from "../runtime/persistenceError";
import type { RunContextRecorder } from "../runtime/runContext";
import { RunControlInterruption } from "../runtime/runControlStore";
import { RunLimitError } from "../runtime/runModelStore";
import { scopedLogger } from "../util/lazyLogger";
import {
  cacheBreakpointFor,
  withCachedLastMessage,
  withCachedSystemPrompt,
} from "./caching";
import {
  beginCompaction,
  type CompactionLink,
  type CompactionTrigger,
} from "./compactionTelemetry";
import {
  type ClearedToolResult,
  estimateMessageTokens,
  estimateTokens,
  estimateToolsOverheadTokens,
  type FitContextResult,
  fitMessagesToContext,
  prepareToolResults,
  splitResumeHistory,
  toolResultMaxBytes,
  truncateWithMarker,
} from "./contextManagement";
import { projectFailedToolCalls } from "./failedToolCallHistory";
import {
  IncompleteModelStreamError,
  isIncompleteModelStreamError,
} from "./incompleteModelStream";
import {
  getInferenceRecorder,
  type InferenceRecorder,
  runWithInferenceRecorder,
} from "./inference-attempt";
import { ModelStreamDrainError } from "./modelStreamDrain";
import {
  type ClaudeThinkingEffort,
  getMaxOutputTokens,
  getModelInfo,
  prefersSequentialToolCalls,
} from "./models";
import {
  currentNativeRolloutOperationKind,
  runWithNativeRolloutOperation,
  withNativeRolloutEvidenceModel,
} from "./native-rollout-evidence";
import { CONCENTRATE_GLM_5_3_MODEL_ID } from "./providers/concentrate";
import { OPENAI_PRO_TIMEOUT_MS } from "./providers/openai-pro-fetch";
import { PENSAR_SPEND_LIMIT_ERROR_CODE } from "./providers/pensar";
import {
  buildModelReasoningOptions,
  carryReasoningSetting,
  getReasoningCapabilities,
  type ReasoningInput,
  type ReasoningProviderOptions,
  type ReasoningSetting,
  resolveReasoningSetting,
} from "./reasoning";
import { STREAM_DEBUG } from "./streamTelemetry";
import { isStreamTransportError } from "./streamTransportError";
import { unwrapStringifiedResponseResult } from "./stringifiedResponseResult";
import {
  type AIAuthConfig,
  CompactionRejectedError,
  checkIfContextLengthError,
  createSummarizationStream,
  getProviderModel,
} from "./utils";

const log = scopedLogger(() => createLogger("ai"));

// Opt-in debug logging for the empty-`{}` / looping response failure; bypasses `silent`.
const RESPONSE_DEBUG =
  process.env.RESPONSE_DEBUG === "1" || process.env.RESPONSE_DEBUG === "true";
const RESPONSE_TOOL_NAME = "response";

function nativeRolloutOperation(
  operation?: AiTelemetryOperation,
): "structured.generate" | "context.summarize" | "tool.repair" {
  if (operation === "apex.context.summarize") return "context.summarize";
  if (operation === "apex.tool.repair") return "tool.repair";
  return "structured.generate";
}

/**
 * Tools whose arguments carry a security-authorization boundary the model must
 * never have re-synthesized by tool-call repair. Repair asks a model to invent
 * schema-valid arguments from a failed call; for these tools a fabricated value
 * (e.g. a default/localhost `target`) would silently bypass deterministic scope
 * enforcement. Repair therefore FAILS CLOSED for them — it returns `null` and
 * the original invalid call is never executed.
 *
 * Result-submission tools (`submit_results`, `document_vulnerability`) are
 * deliberately NOT listed: they carry no authorization boundary, so repair is
 * safe and desirable — it re-prompts the model to fix a mis-shaped field (e.g.
 * `method` sent as an array) instead of dropping a completed recon or a
 * confirmed finding.
 */
const REPAIR_FAIL_CLOSED_TOOLS: ReadonlySet<string> = new Set([
  "spawn_pentest_agent",
]);

/**
 * Whether tool-call repair must fail closed (no argument synthesis) for a tool.
 * Exported for regression tests covering the repaired-invalid-call path.
 */
export function isRepairFailClosedTool(toolName: string): boolean {
  return REPAIR_FAIL_CLOSED_TOOLS.has(toolName);
}

export type AIModel = AnthropicMessagesModelId | OpenAIChatModelId | string; // For gateway and Bedrock model IDs

export type OpenAIReasoningEffort =
  | "none"
  | "minimal"
  | "low"
  | "medium"
  | "high"
  | "xhigh"
  | "max"
  | "ultra";

export const DEFAULT_OPENAI_REASONING_EFFORT: OpenAIReasoningEffort = "medium";

/**
 * Anthropic adaptive-thinking effort hint. Soft guidance for how much the model
 * reasons (see AWS "adaptive thinking"): `low` minimizes thinking while
 * `xhigh` and `max` allow progressively deeper work. Only meaningful for
 * models that support adaptive thinking; ignored elsewhere.
 */
export type ThinkingEffort = ClaudeThinkingEffort;

/** Per-step billing context attached to a usage report, attributing cost to a specific `(sessionId, stepSeq)`. */
export interface UsageStepContext {
  /** Auxiliary calls are accounted separately and do not consume a primary step. */
  usageKind?: "repair" | "summary";
  sessionId?: string;
  stepSeq?: number;
}

/**
 * Context attached to every usage report. The cache counters are always
 * present — zero when the provider supplies none — and are already included
 * in `inputTokens`:
 * `uncachedInputTokens = inputTokens - cacheReadTokens - cacheWriteTokens`.
 */
export interface UsageCallbackContext extends UsageStepContext {
  cacheReadTokens: number;
  cacheWriteTokens: number;
  /** Unique per physical model call; one report never merges several calls. */
  usageEventId?: string;
  /** Stable auxiliary identity within a step; hosts must include it in their ledger key. */
  usageKey?: string;
  /** ISO 8601 time the physical call started. */
  occurredAt?: string;
}

/** Callback for reporting token usage from AI operations. */
export type UsageCallback = (
  modelId: string,
  inputTokens: number,
  outputTokens: number,
  context: UsageCallbackContext,
) => void | Promise<void>;

/**
 * Per-run usage recorder threaded through {@link StreamResponseOpts}. When set
 * it replaces the ALS run sink and the ambient {@link onUsage} callback for
 * that call. Async work is awaited before the next model step. Receives the
 * same cache-aware {@link UsageCallbackContext} as the global callback, so
 * the cached/uncached split travels on the usage event itself.
 */
export type UsageRecorder = (
  model: string,
  inputTokens: number,
  outputTokens: number,
  context?: UsageCallbackContext,
) => void | Promise<void>;

let _usageCallback: UsageCallback | null = null;

/** Ambient default usage sink when no run-context sink is set. */
export function onUsage(cb: UsageCallback | null): void {
  _usageCallback = cb;
}

/** Normalized per-step usage: input/output plus cache buckets, provider-agnostic. */
export interface NormalizedStepUsage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

/**
 * Extract normalized usage from one completed model step. A single function
 * feeds both `onCacheMetrics` and the usage callback so provider metadata is
 * never parsed twice. Anthropic's `providerMetadata.anthropic` wins; the
 * SDK's normalized `usage.inputTokenDetails` is the fallback (Pensar
 * provider). Input stays inclusive of cached tokens.
 */
export function normalizeStepUsage(step: {
  usage?: {
    inputTokens?: number;
    outputTokens?: number;
    inputTokenDetails?: {
      cacheReadTokens?: number;
      cacheWriteTokens?: number;
    };
  };
  providerMetadata?: unknown;
}): NormalizedStepUsage {
  const inputTokens = step.usage?.inputTokens ?? 0;
  const outputTokens = step.usage?.outputTokens ?? 0;

  // Extract Anthropic cache metrics from providerMetadata (direct Anthropic / Bedrock SDK)
  const meta = (
    step.providerMetadata as
      | { anthropic?: Record<string, unknown> }
      | null
      | undefined
  )?.anthropic;
  let cacheRead = (meta?.cacheReadInputTokens as number) ?? 0;
  let cacheWrite = (meta?.cacheCreationInputTokens as number) ?? 0;

  // Pensar provider doesn't populate providerMetadata.anthropic;
  // fall back to the SDK's normalized usage.inputTokenDetails.
  const details = step.usage?.inputTokenDetails;
  if (cacheRead === 0) {
    cacheRead = details?.cacheReadTokens ?? 0;
  }
  if (cacheWrite === 0) {
    cacheWrite = details?.cacheWriteTokens ?? 0;
  }

  return {
    inputTokens,
    outputTokens,
    cacheReadTokens: cacheRead,
    cacheWriteTokens: cacheWrite,
  };
}

// Per-run step counter for billing attribution, scoped via AsyncLocalStorage so
// concurrent runs never race a shared index. Not a strict global sequence —
// the DB `stepSeq` on `agent_messages` remains authoritative; this only labels
// live usage reports.

interface StepContext {
  sessionId?: string;
  /** Next step index to hand out; mutated in place as steps finish. */
  next: number;
  /** Calls already claimed inside step `next` besides its generation, by call key. */
  callsInStep: Map<string, number>;
  /** Per-run usage sink; wins over the ambient {@link onUsage} callback. */
  usageSink?: UsageCallback;
}

const stepContextStore = new AsyncLocalStorage<StepContext>();

/** Runs `fn` in a per-run step-counting context; `streamResponse` steps inside it report usage tagged with `sessionId` and an increasing `stepSeq` starting at `seedStepSeq`. */
export function runWithStepContext<T>(
  opts: {
    sessionId?: string;
    seedStepSeq?: number;
    usageSink?: UsageCallback;
  },
  fn: () => T,
): T {
  const parent = stepContextStore.getStore();
  return stepContextStore.run(
    {
      sessionId: opts.sessionId,
      next: opts.seedStepSeq ?? 0,
      callsInStep: new Map(),
      usageSink: opts.usageSink ?? parent?.usageSink,
    },
    fn,
  );
}

/** Takes and advances the next `stepSeq` for the current run; returns `undefined` outside any run context. */
export function takeStepContext(): UsageStepContext | undefined {
  const store = stepContextStore.getStore();
  if (!store) return undefined;
  const stepSeq = store.next;
  store.next += 1;
  store.callsInStep = new Map();
  return { sessionId: store.sessionId, stepSeq };
}

/** Where one physical call's usage lands: a step and the call's ordinal inside it. */
export interface UsageSlot {
  step: UsageStepContext | undefined;
  /** Stable auxiliary identity reported as `usageKey`; absent for the step's own generation. */
  usageKey?: string;
  /**
   * `0` for the step's own generation; any other call is its key plus the
   * attempt under that key, so a call a replay skips never shifts another's id.
   */
  call: string;
}

/**
 * Claims a slot inside the step in progress, without advancing `stepSeq`, for
 * a call that shares it: `key` names the call stably across replay, such as
 * `repair:<toolCallId>` or `summary`.
 */
export function claimCallInStep(
  key: string,
  response?: {
    id: string;
    kind: "repair" | "summary";
    step?: UsageStepContext;
    usageKey?: string;
  },
): UsageSlot {
  const store = stepContextStore.getStore();
  if (response)
    return {
      step: {
        ...(response.step ??
          (store && { sessionId: store.sessionId, stepSeq: store.next })),
        usageKind: response.kind,
      },
      call: JSON.stringify([key, response.id]),
      ...(response.usageKey && { usageKey: response.usageKey }),
    };
  if (!store) return { step: undefined, call: key };
  const attempt = store.callsInStep.get(key) ?? 0;
  store.callsInStep.set(key, attempt + 1);
  return {
    step: { sessionId: store.sessionId, stepSeq: store.next },
    call: `${key}:${attempt}`,
  };
}

/** Stable across durable replay inside a session; random only where nothing stable exists. */
function usageEventId({ step, call }: UsageSlot): string {
  if (step?.sessionId === undefined || step.stepSeq === undefined) {
    return randomUUID();
  }
  return `${step.sessionId}:${step.stepSeq}:${call}`;
}

/**
 * Wraps `model` to record when its latest provider attempt started, SDK
 * retries included, so usage is dated by the attempt that produced it.
 */
export function trackAttemptStart(model: LanguageModelV3): {
  model: LanguageModelV3;
  startedAt: () => Date | undefined;
} {
  let startedAt: Date | undefined;
  return {
    model: wrapLanguageModel({
      model,
      middleware: {
        specificationVersion: "v3",
        wrapGenerate: ({ doGenerate }) => {
          startedAt = new Date();
          return doGenerate();
        },
        wrapStream: ({ doStream }) => {
          startedAt = new Date();
          return doStream();
        },
      },
    }),
    startedAt: () => startedAt,
  };
}

function withSummaryResponseIds(model: LanguageModelV3): LanguageModelV3 {
  return {
    specificationVersion: model.specificationVersion,
    provider: model.provider,
    modelId: model.modelId,
    supportedUrls: model.supportedUrls,
    doGenerate: (opts) => model.doGenerate(opts),
    async doStream(opts) {
      const isSummary =
        currentNativeRolloutOperationKind() === "context.summarize";
      const source = await model.doStream(opts);
      if (!isSummary) return source;

      const reader = source.stream.getReader();
      let fallbackId: string | undefined;
      return {
        ...source,
        stream: new ReadableStream(
          {
            async pull(controller) {
              try {
                const next = await reader.read();
                if (next.done) {
                  reader.releaseLock();
                  controller.close();
                } else {
                  const part = next.value;
                  if (part.type === "response-metadata" && part.id === "") {
                    fallbackId ??= newAttemptId();
                    controller.enqueue({ ...part, id: fallbackId });
                  } else {
                    controller.enqueue(part);
                  }
                }
              } catch (error) {
                reader.releaseLock();
                throw error;
              }
            },
            async cancel(reason) {
              try {
                await reader.cancel(reason);
              } finally {
                reader.releaseLock();
              }
            },
          },
          { highWaterMark: 0 },
        ),
      };
    },
  };
}

/**
 * Report one physical model call to a usage sink. Unless the call brings the
 * `slot` it claimed inside a step, it takes the next `stepSeq` whenever a sink
 * is present (including zero-token steps) so the index stays aligned with the
 * AI SDK. Skips the callback itself when both token counts are 0.
 */
async function emitUsage(
  model: string,
  stepUsage: NormalizedStepUsage,
  sink: UsageRecorder | UsageCallback | null | undefined,
  call: {
    startedAt: Date | undefined;
    slot?: UsageSlot;
    includeEmpty?: boolean;
  },
): Promise<UsageStepContext | undefined> {
  if (!sink) return;
  const slot = call.slot ?? { step: takeStepContext(), call: "0" };
  if (
    !call.includeEmpty &&
    stepUsage.inputTokens <= 0 &&
    stepUsage.outputTokens <= 0
  )
    return slot.step;
  await sink(model, stepUsage.inputTokens, stepUsage.outputTokens, {
    ...slot.step,
    cacheReadTokens: stepUsage.cacheReadTokens,
    cacheWriteTokens: stepUsage.cacheWriteTokens,
    usageEventId: usageEventId(slot),
    ...(slot.usageKey && { usageKey: slot.usageKey }),
    ...(call.startedAt && { occurredAt: call.startedAt.toISOString() }),
  });
  return slot.step;
}

function normalizeProviderUsage(input: {
  usage: LanguageModelV3Usage;
  providerMetadata?: ProviderMetadata;
}): NormalizedStepUsage {
  return normalizeStepUsage({
    usage: {
      inputTokens: input.usage.inputTokens.total ?? 0,
      outputTokens: input.usage.outputTokens.total ?? 0,
      inputTokenDetails: {
        cacheReadTokens: input.usage.inputTokens.cacheRead ?? 0,
        cacheWriteTokens: input.usage.inputTokens.cacheWrite ?? 0,
      },
    },
    providerMetadata: input.providerMetadata,
  });
}

/** Reports a call made inside the step in progress, under the slot it claimed when it started. */
export async function reportCallInStep(
  model: string,
  call: {
    usage: LanguageModelUsage;
    providerMetadata?: ProviderMetadata;
    startedAt: Date | undefined;
    slot: UsageSlot;
  },
  usageRecorder: UsageRecorder | undefined,
): Promise<void> {
  await emitUsage(
    model,
    normalizeStepUsage(call),
    resolveUsageSink(usageRecorder),
    call,
  );
}

/** @internal */
export async function reportStreamCallInStep(
  opts: StreamResponseOpts,
  call: Parameters<typeof reportCallInStep>[1],
): Promise<void> {
  try {
    await reportCallInStep(opts.model, call, opts.usageRecorder);
  } catch (error) {
    const internal = opts as InternalStreamResponseOpts;
    internal[STREAM_SETTLEMENT] ??= {};
    internal[STREAM_SETTLEMENT].failure ??= { error };
    throw error;
  }
}

/**
 * Runs one single-step `generateText` and reports its usage through `report`,
 * also when its output fails schema validation and the call throws.
 */
async function withCallUsage<T>(
  run: (
    onStepFinish: (step: {
      usage: LanguageModelUsage;
      providerMetadata?: ProviderMetadata;
      response?: { id: string };
    }) => void,
  ) => Promise<T>,
  report: (call: {
    usage: LanguageModelUsage;
    providerMetadata?: ProviderMetadata;
    response?: { id: string };
  }) => Promise<void>,
): Promise<T> {
  let finished: Parameters<typeof report>[0] | undefined;
  const reportFinished = async () => {
    if (finished) await report(finished);
  };
  let result: T;
  try {
    result = await run(({ usage, providerMetadata, response }) => {
      finished = { usage, providerMetadata, response };
    });
  } catch (error) {
    await reportFinished();
    throw error;
  }
  await reportFinished();
  return result;
}

/** explicit recorder > ALS run sink > ambient {@link onUsage}. */
function resolveUsageSink(
  explicit?: UsageRecorder,
): UsageRecorder | UsageCallback | null {
  return explicit ?? stepContextStore.getStore()?.usageSink ?? _usageCallback;
}

export type AIModelProvider =
  | "custom"
  | "anthropic"
  | "openai"
  | "google"
  | "openrouter"
  | "concentrate"
  | "inference"
  | "bedrock"
  | "bedrock-mantle"
  | "pensar"
  | "inception"
  | "hoonify"
  | "ollama"
  | "local";

/** Conservative default when `getModelInfo` doesn't have a `contextLength`. */
export function getContextWindow(
  modelId: string,
  customProviders?: CustomProviders,
  hoonifyModels?: HoonifyModel[],
  ollama?: OllamaCatalog,
): number {
  if (modelId.startsWith("ollama:"))
    return resolveOllamaModel(modelId, ollama).model.contextLength;
  if (modelId.startsWith("hoonify:"))
    return resolveHoonifyModel(modelId, hoonifyModels).contextLength;
  if (parseCustomModelId(modelId))
    return resolveCustomModel(modelId, customProviders).model.contextLength;
  return getModelInfo(modelId).contextLength ?? 200_000;
}

function checkIfRateLimitError(error: unknown): boolean {
  const errObj =
    typeof error === "object" && error !== null
      ? (error as Record<string, unknown>)
      : {};

  if (errObj.code === PENSAR_SPEND_LIMIT_ERROR_CODE) return false;
  if (
    typeof errObj.statusCode === "number" &&
    [429, 503, 529].includes(errObj.statusCode)
  ) {
    return true;
  }
  // SDK RetryError (AI_RetryError) hides the cause behind lastError/errors
  if (RetryError.isInstance(error)) {
    const lastError = error.lastError;
    if (
      typeof lastError === "object" &&
      lastError !== null &&
      "code" in lastError &&
      lastError.code === PENSAR_SPEND_LIMIT_ERROR_CODE
    ) {
      return false;
    }
    if (checkIfRateLimitError(lastError)) return true;
    // A final failing status decides: an earlier 429 does not make a later 403 a rate limit.
    if (failedStatus(lastError) !== undefined) return false;
    if (APICallError.isInstance(lastError) && !lastError.isRetryable)
      return false;
    return error.errors.some(checkIfRateLimitError);
  }

  // Check message — works for both Error instances and plain objects
  // (Bedrock streaming errors are plain { message: "..." } records)
  const errorMessage = (
    typeof errObj.message === "string" ? errObj.message : ""
  ).toLowerCase();
  const errorCode = String(
    typeof errObj.code === "string" ? errObj.code : "",
  ).toLowerCase();
  // AWS SDK errors surface the exception type via .name
  const errorName = (
    typeof errObj.name === "string" ? errObj.name : ""
  ).toLowerCase();
  // Bedrock HTTP-level errors include $metadata.httpStatusCode
  const httpStatus =
    typeof errObj.$metadata === "object" && errObj.$metadata !== null
      ? (errObj.$metadata as Record<string, unknown>).httpStatusCode
      : undefined;
  // Stringified fallback for opaque error objects (e.g. Bedrock stream records)
  const errorString =
    errorMessage || errorName ? "" : String(error).toLowerCase();

  return (
    // Message-based detection
    errorMessage.includes("too many tokens") ||
    errorMessage.includes("rate limit") ||
    errorMessage.includes("request rate") ||
    errorMessage.includes("throttl") ||
    errorMessage.includes("overloaded") ||
    errorMessage.includes("too many requests") ||
    errorMessage.includes("please wait") ||
    errorMessage.includes("service unavailable") ||
    // AWS SDK exception names (ThrottlingException, TooManyRequestsException)
    errorName.includes("throttl") ||
    errorName.includes("toomanyrequests") ||
    errorName.includes("serviceunavailable") ||
    // Error codes
    errorCode === "rate_limit_exceeded" ||
    errorCode === "throttling" ||
    errorCode === "429" ||
    // HTTP status from AWS SDK $metadata
    httpStatus === 429 ||
    httpStatus === 529 ||
    httpStatus === 503 ||
    // Fallback: stringified error for opaque Bedrock stream records
    errorString.includes("throttl") ||
    errorString.includes("too many") ||
    errorString.includes("request rate")
  );
}

/** Rate-limit retries on the primary model before a call moves to its fallback. */
const FALLBACK_AFTER_RATE_LIMIT_RETRIES = 2;

interface FallbackCapable extends ReasoningInput {
  model: AIModel;
  fallbackModel?: AIModel;
  authConfig?: AIAuthConfig;
  sessionId?: string;
}

function shouldSwitchToFallback(
  opts: FallbackCapable,
  rateLimitRetries: number,
): boolean {
  return (
    opts.fallbackModel !== undefined &&
    rateLimitRetries >= FALLBACK_AFTER_RATE_LIMIT_RETRIES
  );
}

/** Moves a call onto its fallback for good: clearing `fallbackModel` means there is no second switch. */
function withFallbackModel<T extends FallbackCapable>(opts: T): T {
  const model = opts.fallbackModel ?? opts.model;
  const customProviders = opts.authConfig?.customProviders;
  return {
    ...opts,
    model,
    fallbackModel: undefined,
    reasoning: carryReasoningSetting(
      model,
      resolveReasoningSetting(opts.model, { ...opts, customProviders }),
      customProviders,
    ),
  };
}

function errorStatusCode(error: unknown): number | undefined {
  if (RetryError.isInstance(error)) return errorStatusCode(error.lastError);
  if (typeof error !== "object" || error === null) return undefined;
  const { statusCode, $metadata } = error as {
    statusCode?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  };
  if (typeof statusCode === "number") return statusCode;
  return typeof $metadata?.httpStatusCode === "number"
    ? $metadata.httpStatusCode
    : undefined;
}

/** A provider error inside an HTTP 200 body carries 200; only a failing status can decide. */
function failedStatus(error: unknown): number | undefined {
  const status = errorStatusCode(error);
  return status !== undefined && status >= 400 ? status : undefined;
}

function logModelFallback(opts: FallbackCapable, error: unknown): void {
  log.warn("Model rate limited; switching to its fallback model", {
    workspaceId: opts.authConfig?.workspaceId,
    sessionId: opts.sessionId,
    primaryModel: opts.model,
    fallbackModel: opts.fallbackModel,
    status: errorStatusCode(error),
    error: error instanceof Error ? error.message : String(error),
  });
}

/**
 * History as another model may see it. What is bound to the model that wrote
 * it goes: reasoning parts, provider options (cache breakpoints, signatures)
 * and the system message generated for its cache breakpoint, which the next
 * entry rebuilds for the new model.
 */
function historyForAnotherModel(
  messages: ModelMessage[],
  generatedSystem: string | undefined,
): ModelMessage[] {
  const [first, ...rest] = messages;
  const history =
    first?.role === "system" && first.content === generatedSystem
      ? rest
      : messages;
  return history.flatMap((message): ModelMessage[] => {
    const { providerOptions: _bound, ...plain } = message;
    if (typeof plain.content === "string") return [plain as ModelMessage];
    const content = plain.content
      .filter((part) => part.type !== "reasoning")
      .map((part) => {
        if (!("providerOptions" in part)) return part;
        const { providerOptions: _partBound, ...unbound } = part;
        return unbound;
      });
    if (content.length === 0 && plain.content.length > 0) return [];
    return [{ ...plain, content } as ModelMessage];
  });
}

function onFallbackModel(opts: StreamResponseOpts): StreamResponseOpts {
  const switched = withFallbackModel(opts);
  if (switched.model === opts.model || !opts.messages) return switched;
  return {
    ...switched,
    messages: historyForAnotherModel(
      opts.messages,
      applySequentialToolCallPolicy(opts.system, opts.tools, opts.model),
    ),
  };
}

// Injected into the system prompt for models that mis-parse parallel tool
// calls (DeepSeek V3.1 on Bedrock). See prefersSequentialToolCalls.
const SEQUENTIAL_TOOL_CALL_INSTRUCTION =
  "CRITICAL TOOL-CALLING RULE: Emit EXACTLY ONE tool call per response. " +
  "Never emit more than one tool call in a single turn. After each tool call, " +
  "wait for its result before making the next one. Emitting multiple tool " +
  "calls in one turn corrupts their arguments.";

// Returns the system prompt that is actually sent to the provider, accounting
// for the sequential-tool-call policy appended for models that mis-parse
// parallel tool calls. Token budgeting (`fitMessagesToContext`) must use this
// value, not the raw `system`, or it underestimates the system prompt size and
// overestimates the message budget near the context limit.
function applySequentialToolCallPolicy(
  system: string | undefined,
  tools: ToolSet | undefined,
  model: AIModel,
): string | undefined {
  if (
    tools &&
    Object.keys(tools).length > 0 &&
    prefersSequentialToolCalls(model) &&
    // A continued run's saved system prompt already ends with it.
    !system?.endsWith(SEQUENTIAL_TOOL_CALL_INSTRUCTION)
  ) {
    return `${system ? `${system}\n\n` : ""}${SEQUENTIAL_TOOL_CALL_INSTRUCTION}`;
  }
  return system;
}

// The structured-output `response` tool is injected by the caller alongside its
// own tools, so an allowlist of those tools must not hide it from the model.
// Composed into `resolveEffectiveTools` at the call site so the executable map
// keeps `response` even when a caller omits it from `activeTools`.
export function withResponseToolActive(
  tools: ToolSet | undefined,
  activeTools: string[] | undefined,
): string[] | undefined {
  if (
    !tools ||
    !activeTools ||
    activeTools.length === 0 ||
    !(RESPONSE_TOOL_NAME in tools) ||
    activeTools.includes(RESPONSE_TOOL_NAME)
  ) {
    return activeTools;
  }
  return [...activeTools, RESPONSE_TOOL_NAME];
}

/**
 * Resolve the effective toolset from `activeTools` before any context
 * fitting. The AI SDK treats `activeTools` as advertise-only — it still
 * parses, executes, and enumerates every tool in the full map — so the
 * executable map itself must be filtered here for budgeting, provider
 * exposure, execution, and repair to agree. Built with DefineOwnProperty
 * semantics so prototype-shaped names like `__proto__` survive as own keys.
 * Feed it `withResponseToolActive(tools, activeTools)` so the injected
 * structured-output tool survives the filter.
 */
export function resolveEffectiveTools(
  tools: ToolSet | undefined,
  activeTools: string[] | undefined,
): Pick<StreamResponseOpts, "tools" | "activeTools"> {
  if (!tools || !activeTools) return {};
  if (activeTools.length === 0) return { tools: {}, activeTools: undefined };
  const allow = new Set(activeTools);
  return {
    tools: Object.fromEntries(
      Object.entries(tools).filter(([name]) => allow.has(name)),
    ),
    activeTools: undefined,
  };
}

// Kept for callers/tests that filter a tool map without consuming `activeTools`
// (e.g. `withResponseToolActive` composition). `resolveEffectiveTools` is the
// stream-loop entry point; this is the same filter returning just the map.
export function restrictToolsToActive(
  tools: ToolSet | undefined,
  activeTools: string[] | undefined,
): ToolSet | undefined {
  if (!tools || !activeTools || activeTools.length === 0) {
    return tools;
  }
  const allow = new Set(activeTools);
  const restricted: ToolSet = {};
  for (const [name, tool] of Object.entries(tools)) {
    if (allow.has(name)) {
      restricted[name] = tool;
    }
  }
  return restricted;
}

const MAX_RATE_LIMIT_RETRIES = 20;
const MAX_IDLE_RESUME_RETRIES = 3;
// Empty `other` endings arrive in provider bursts lasting minutes; ~2 min of backoff spans one.
const MAX_EMPTY_FINISH_RETRIES = 6;
const EMPTY_FINISH_BASE_DELAY_MS = 2000;
const EMPTY_FINISH_MAX_DELAY_MS = 60_000;
const STREAM_IDLE_TIMEOUT_MS = 5 * 60 * 1000; // 5 minutes

// Observe the existing depth allowance only for accepted restarts.
export async function recordContextRestart(
  depth: number,
  opts?: Pick<StreamResponseOpts, "inferenceRecorder">,
): Promise<void> {
  if (depth > MAX_RESTART_DEPTH) return;
  await getInferenceRecorder(opts)?.retry({
    authority: "context-restart",
    count: depth,
    maxRetries: MAX_RESTART_DEPTH,
    delayMs: 0,
  });
}

function getStreamIdleTimeoutMs(model: AIModel): number {
  // Pro cannot stream progress while reasoning; wait for its completed response.
  return /^(?:openai\/)?gpt-5\.5-pro(?:-|$)/.test(model)
    ? OPENAI_PRO_TIMEOUT_MS
    : STREAM_IDLE_TIMEOUT_MS;
}

/** A step the provider ended with `other`, no content and no token usage: a transient provider failure. */
class EmptyProviderFinishError extends Error {
  constructor(readonly diagnostics: ReturnType<typeof finishDiagnostics>) {
    super("Provider finished without content or token usage");
    this.name = "EmptyProviderFinishError";
  }
}

function hasNoUsage(usage: LanguageModelUsage): boolean {
  return !usage.inputTokens && !usage.outputTokens && !usage.totalTokens;
}

class StreamIdleTimeoutError extends Error {
  constructor(idleMs: number) {
    super(`Stream idle for ${Math.round(idleMs / 1000)}s — no chunks received`);
    this.name = "StreamIdleTimeoutError";
  }
}

type UpstreamProgress = {
  resetIdleTimer?: () => void;
  receipt?: Promise<unknown>;
  providerFinished: boolean;
};

/**
 * Wraps an async iterable with a per-chunk idle timeout. If no chunk arrives
 * within `idleMs`, throws a {@link StreamIdleTimeoutError} so the caller can
 * resume the conversation from accumulated messages.
 *
 * @param isIdleTimerActive Optional predicate evaluated before awaiting each
 *   chunk. When it returns `false` the timer is skipped for that chunk and we
 *   wait indefinitely. This lets callers suppress the timeout during expected
 *   long pauses (e.g. while a tool call is executing) so a slow tool isn't
 *   misread as a stalled provider stream.
 */
async function* withIdleTimeout<T>(
  stream: AsyncIterable<T>,
  idleMs: number,
  isIdleTimerActive?: () => boolean,
  upstream?: UpstreamProgress,
): AsyncGenerator<T> {
  const iterator = stream[Symbol.asyncIterator]();
  try {
    while (true) {
      const timerActive = isIdleTimerActive?.() ?? true;
      let result: IteratorResult<T>;
      if (timerActive) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          result = await Promise.race([
            iterator.next(),
            new Promise<never>((_, reject) => {
              // A pause that began after the timer was armed restarts it rather than failing the stream.
              const reset = () => {
                clearTimeout(timer);
                if (upstream?.receipt) return;
                timer = setTimeout(() => {
                  if (isIdleTimerActive?.() ?? true)
                    reject(new StreamIdleTimeoutError(idleMs));
                  else reset();
                }, idleMs);
                if (typeof timer === "object" && "unref" in timer)
                  timer.unref();
              };
              if (upstream) upstream.resetIdleTimer = reset;
              reset();
            }),
          ]);
        } finally {
          if (upstream) upstream.resetIdleTimer = undefined;
          clearTimeout(timer);
        }
      } else {
        result = await iterator.next();
      }

      if (result.done) return;
      yield result.value;
    }
  } finally {
    // Best-effort cleanup — don't block on a stuck iterator. The underlying
    // stream may be wedged (that's why we're here), so a hanging return()
    // would deadlock the consumer.
    iterator.return?.()?.catch?.(() => {});
  }
}

function isStreamIdleTimeoutError(error: unknown): boolean {
  // AI SDK may rewrap the error, so walk `cause`.
  for (let e: unknown = error, depth = 0; e != null && depth < 6; depth++) {
    if (
      e instanceof StreamIdleTimeoutError ||
      (e as { name?: unknown }).name === "StreamIdleTimeoutError"
    )
      return true;
    e = (e as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * Gates the idle-timeout in {@link withIdleTimeout} so it only fires while
 * we're waiting on the **model**, not while a tool is executing.
 *
 * The provider stream emits nothing between a `tool-call` chunk and the
 * matching `tool-result`. A slow tool (e.g. `run_attack_surface`, which
 * spawns a multi-minute sub-agent) would otherwise be misread as a stalled
 * stream — triggering the auto-resume path and causing the model to re-issue
 * the same tool call, which spawns a duplicate sub-agent.
 *
 * Parallel tool calls are tracked by `toolCallId`. Duplicate `tool-call`
 * chunks for the same id (defensive — should never happen in practice) are
 * deduplicated. Terminal chunks (`tool-result` / `tool-error`) without a
 * matching open call are ignored so the counter can never go negative.
 *
 * EXCEPTION: `response` is never gated — its `execute` returns synchronously so
 * it's not a slow tool, but a Bedrock stream wedging mid-payload while
 * streaming its (often large) args would otherwise suppress the idle timeout
 * forever (confirmed hang). Leaving it ungated keeps idle-timeout auto-resume working.
 */
const NON_GATED_TOOLS = new Set<string>(["response"]);

function createToolExecutionGate(): {
  shouldEnforceIdleTimeout: () => boolean;
  observe: (chunk: {
    type: string;
    toolCallId?: string;
    toolName?: string;
    preliminary?: boolean;
  }) => void;
} {
  let inFlight = 0;
  const open = new Set<string>();

  return {
    shouldEnforceIdleTimeout: () => inFlight === 0,
    observe: (chunk) => {
      if (chunk.type === "tool-result" && chunk.preliminary) return;
      if (chunk.type === "tool-call") {
        if (chunk.toolName && NON_GATED_TOOLS.has(chunk.toolName)) return;
        const id = chunk.toolCallId;
        if (id) {
          if (!open.has(id)) {
            open.add(id);
            inFlight++;
          }
        } else {
          inFlight++;
        }
      } else if (chunk.type === "tool-result" || chunk.type === "tool-error") {
        // A failed tool is just as terminal for the gate as a successful one —
        // without this, a tool-error leaves its slot open forever, suppressing
        // the idle timeout for the rest of the run.
        const id = chunk.toolCallId;
        if (id) {
          if (open.delete(id)) {
            inFlight = Math.max(0, inFlight - 1);
          }
        } else if (!(chunk.toolName && NON_GATED_TOOLS.has(chunk.toolName))) {
          inFlight = Math.max(0, inFlight - 1);
        }
      }
    },
  };
}

class InStreamCompactionRequired extends Error {
  constructor(readonly fitted: FitContextResult) {
    super("In-stream compaction required before provider dispatch");
  }
}

// Retry once after new tool output, then let fitting handle this turn.
const MAX_PROACTIVE_SUMMARY_FAILURES = 2;

export const OUTPUT_RESERVE_TOKENS = 32_000;

// Summarize once history reaches this share of its budget.
const SUMMARY_THRESHOLD = 0.8;

function streamOutputTokenLimit(opts: StreamResponseOpts): number {
  const configured = getMaxOutputTokens(
    opts.model,
    opts.authConfig?.customProviders,
    opts.authConfig?.hoonifyModels,
    opts.authConfig?.ollama,
  );
  // Conversation calls and multi-step tool calls enter the shared history fitter.
  if (!opts.messages?.length && !Object.keys(opts.tools ?? {}).length)
    return configured;
  const contextWindow = getContextWindow(
    opts.model,
    opts.authConfig?.customProviders,
    opts.authConfig?.hoonifyModels,
    opts.authConfig?.ollama,
  );
  const system = applySequentialToolCallPolicy(
    opts.system,
    opts.tools,
    opts.model,
  );
  const overhead = estimateToolsOverheadTokens(opts.tools) + 1_000;
  const systemTokens = system ? estimateTokens(system) : 0;
  const usable = contextWindow - overhead - systemTokens - 10_000;
  // An already overfull fixed prompt still uses the existing recovery path.
  if (usable < 2) return configured;
  const capability = getReasoningCapabilities(
    opts.model,
    opts.authConfig?.customProviders,
  );
  const setting = resolveReasoningSetting(opts.model, {
    ...opts,
    customProviders: opts.authConfig?.customProviders,
  });
  const minimum =
    capability.thinking === "budget" &&
    capability.transport !== "google" &&
    setting !== undefined &&
    setting !== "disabled" &&
    setting !== "none" &&
    !(setting === "default" && capability.defaultEnabled === false)
      ? 2048
      : 1;
  // Reserve like Claude Code's 32K default output; reserving the model's full
  // 128K starved history on 200K windows. Calls still get the room left over.
  return Math.min(
    configured,
    OUTPUT_RESERVE_TOKENS,
    Math.max(minimum, Math.floor(usable / 2)),
  );
}

function shouldSummarizeBeforeFitting(
  messages: ModelMessage[],
  contextWindow: number,
  maxOutputTokens: number,
  overheadTokens: number,
  safetyMarginTokens: number,
  system?: string,
  toolChoice?: ToolChoice<ToolSet>,
): boolean {
  const historyBudget =
    contextWindow -
    maxOutputTokens -
    overheadTokens -
    safetyMarginTokens -
    (system ? estimateTokens(system) : 0);
  const estimatedHistoryTokens = estimateMessageTokens(messages);
  // Forced-tool replays missed the summary cache; keep their fitted history path.
  return (
    historyBudget > 0 &&
    messages.length > 2 &&
    toolChoice !== "required" &&
    typeof toolChoice !== "object" &&
    estimatedHistoryTokens >= Math.floor(historyBudget * SUMMARY_THRESHOLD)
  );
}

function isEmptyAssistantMessage(message: ModelMessage): boolean {
  if (message.role !== "assistant") return false;
  if (typeof message.content === "string")
    return message.content.trim().length === 0;
  return message.content.every(
    (part) => part.type === "text" && part.text.trim().length === 0,
  );
}

function hasAssistantToolCall(message: ModelMessage): boolean {
  return (
    message.role === "assistant" &&
    Array.isArray(message.content) &&
    message.content.some((part) => part.type === "tool-call")
  );
}

function stripTrailingEmptyAssistantMessages(
  messages: ModelMessage[],
): ModelMessage[] {
  let end = messages.length;
  while (end > 0) {
    const tail = messages[end - 1];
    if (!tail || !isEmptyAssistantMessage(tail)) break;
    end -= 1;
  }
  return end === messages.length ? messages : messages.slice(0, end);
}

/**
 * Prepares accumulated history for a retry/resume call so models that forbid
 * assistant prefill (e.g. Claude 4.6+) do not reject a trailing assistant turn.
 */
export function normalizeResumeMessages(
  messages: ModelMessage[],
): ModelMessage[] {
  const trimmed = stripTrailingEmptyAssistantMessages(messages);
  const last = trimmed.at(-1);
  if (last?.role === "assistant" && !hasAssistantToolCall(last)) {
    return [...trimmed, { role: "user", content: "Continue." }];
  }
  return trimmed;
}

function retryBudgetOf(opts: StreamResponseOpts): StreamRetryBudget {
  const budget = (opts as InternalStreamResponseOpts)[STREAM_RETRY_BUDGET];
  if (!budget) {
    throw new Error("stream recovery wrapper reached without a retry budget");
  }
  return budget;
}

function combineUsage(
  a: LanguageModelUsage,
  b: LanguageModelUsage,
): LanguageModelUsage {
  const sum = (left: number | undefined, right: number | undefined) =>
    left === undefined && right === undefined
      ? undefined
      : (left ?? 0) + (right ?? 0);
  return {
    inputTokens: sum(a.inputTokens, b.inputTokens),
    outputTokens: sum(a.outputTokens, b.outputTokens),
    totalTokens: sum(a.totalTokens, b.totalTokens),
    inputTokenDetails: {
      noCacheTokens: sum(
        a.inputTokenDetails?.noCacheTokens,
        b.inputTokenDetails?.noCacheTokens,
      ),
      cacheReadTokens: sum(
        a.inputTokenDetails?.cacheReadTokens,
        b.inputTokenDetails?.cacheReadTokens,
      ),
      cacheWriteTokens: sum(
        a.inputTokenDetails?.cacheWriteTokens,
        b.inputTokenDetails?.cacheWriteTokens,
      ),
    },
    outputTokenDetails: {
      textTokens: sum(
        a.outputTokenDetails?.textTokens,
        b.outputTokenDetails?.textTokens,
      ),
      reasoningTokens: sum(
        a.outputTokenDetails?.reasoningTokens,
        b.outputTokenDetails?.reasoningTokens,
      ),
    },
    reasoningTokens: sum(a.reasoningTokens, b.reasoningTokens),
    cachedInputTokens: sum(a.cachedInputTokens, b.cachedInputTokens),
  };
}

// Helper function to wrap a stream with error handling for async errors
function wrapStreamWithErrorHandler(
  originalStream: StreamTextResult<ToolSet, never>,
  messagesContainer: {
    current: ModelMessage[];
    completed?: ModelMessage[];
    completedSteps?: StepResult<ToolSet>[];
  },
  opts: StreamResponseOpts,
  model: LanguageModelV3,
  silent?: boolean,
  delegated = false,
  generationSpans?: GenerationSpanTracker,
  drainIdleStream?: (reason: unknown) => Promise<void>,
  settleAttempt?: () => Promise<void>,
  settleStepEffects?: () => Promise<void>,
  upstream?: UpstreamProgress,
): StreamTextResult<ToolSet, never> {
  const budget = retryBudgetOf(opts);
  const settlement = (opts as InternalStreamResponseOpts)[STREAM_SETTLEMENT];
  if (!settlement) throw new Error("Stream settlement state missing");
  const checkSettlement = () => {
    if (settlement.failure) throw settlement.failure.error;
  };
  const settleConsumption = async () => {
    try {
      await settleAttempt?.();
    } finally {
      checkSettlement();
    }
  };
  // Create a lazy getter for fullStream that wraps it with error handling
  let wrappedStream: AsyncIterable<TextStreamPart<ToolSet>> | null = null;
  // Result fields must describe the attempt that produced the consumed
  // chunks, not the attempt that failed and was replaced.
  let finalAttempt: StreamTextResult<ToolSet, never> = originalStream;
  let continuedAfterSuccess = false;
  let continuedAfterTransportFailure = false;
  let recoveredAttemptSteps: StepResult<ToolSet>[] = [];
  let recoveredAttemptUsage: LanguageModelUsage | undefined;
  let consumptionStarted = false;
  let settleAttempts!: () => void;
  const attemptsSettled = new Promise<void>((resolve) => {
    settleAttempts = resolve;
  });

  const handler = {
    get(_target: StreamTextResult<ToolSet, never>, prop: string | symbol) {
      // Intercept access to fullStream
      if (prop === "fullStream") {
        if (!wrappedStream) {
          // Tool-execution gate: keeps the idle timer paused while a tool
          // is in flight (see {@link createToolExecutionGate}). The gate's
          // predicate is read by `withIdleTimeout` at the top of each
          // iteration — which always runs AFTER the previous chunk's body
          // finished mutating the gate, so observations are always visible
          // before the next idle-race begins.
          const toolGate = createToolExecutionGate();

          wrappedStream = (async function* () {
            consumptionStarted = true;
            let streamError: unknown;
            let settlingTurn = false;
            const errorTail: TextStreamPart<ToolSet>[] = [];
            const currentStepToolCalls = new Set<string>();
            const pendingToolInputs = new Map<string, string>();
            let finish:
              | Extract<TextStreamPart<ToolSet>, { type: "finish" }>
              | undefined;
            try {
              const chunks = delegated
                ? originalStream.fullStream
                : withIdleTimeout(
                    originalStream.fullStream,
                    getStreamIdleTimeoutMs(opts.model),
                    () =>
                      toolGate.shouldEnforceIdleTimeout() &&
                      !isWaitingForPendingMessages(opts),
                    upstream,
                  );
              for await (const chunk of chunks) {
                toolGate.observe(chunk);
                if (chunk.type === "tool-input-start")
                  pendingToolInputs.set(chunk.id, chunk.toolName);
                if (chunk.type === "tool-call") {
                  currentStepToolCalls.add(chunk.toolCallId);
                  pendingToolInputs.delete(chunk.toolCallId);
                }
                if (chunk.type === "tool-error")
                  pendingToolInputs.delete(chunk.toolCallId);

                // [response-debug] Log AI-SDK-level response-tool chunks / finish-step, below the consume() loop.
                if (RESPONSE_DEBUG) {
                  const c = chunk as {
                    type: string;
                    toolName?: string;
                    toolCallId?: string;
                    finishReason?: string;
                    invalid?: boolean;
                  };
                  if (
                    (c.type === "tool-call" ||
                      c.type === "tool-error" ||
                      c.type === "tool-result") &&
                    c.toolName === RESPONSE_TOOL_NAME
                  ) {
                    log.warn(
                      `[response-debug] ai-layer chunk=${c.type} response id=${c.toolCallId} invalid=${c.invalid === true}`,
                    );
                  } else if (c.type === "finish-step") {
                    log.warn(
                      `[response-debug] ai-layer finish-step finishReason=${c.finishReason}`,
                    );
                  }
                }

                // Only stream-level errors are fatal; tool-level errors
                // flow through so the UI renders them as failed tool results.
                // Instead of throwing mid-stream, capture the error and drain
                // the tail (finish-step/finish): the AI SDK's terminal
                // lifecycle — root-span end included — only runs when the
                // stream completes, and aborting the iteration leaks it.
                if (chunk.type === "error") {
                  streamError = (chunk as unknown as { error: unknown }).error;
                  // Mark the root generation span failed NOW: the SDK's
                  // flush ends it mid-drain, before the loop exits — a
                  // later mark is a no-op on an ended span.
                  generationSpans?.markFailed(streamError);
                  continue;
                }
                // A provider stream that closes before its stop event reports
                // "other" with no raw reason: the turn was cut off, not ended.
                // Once resumes are spent, the turn ends with what it has.
                const isCutOffStep =
                  chunk.type === "finish-step" &&
                  chunk.finishReason === "other" &&
                  chunk.rawFinishReason === undefined &&
                  currentStepToolCalls.size === 0;
                if (
                  streamError === undefined &&
                  isCutOffStep &&
                  budget.idleResume < MAX_IDLE_RESUME_RETRIES
                ) {
                  streamError = new IncompleteModelStreamError();
                  generationSpans?.markFailed(streamError);
                }
                // Keep tool outcomes visible while draining; defer step closure until recovery decides its outcome.
                if (streamError !== undefined) {
                  if (
                    chunk.type === "tool-result" ||
                    chunk.type === "tool-error"
                  )
                    yield chunk;
                  if (chunk.type === "finish-step" || chunk.type === "finish")
                    errorTail.push(chunk);
                  continue;
                }

                // Retry caps bound consecutive failures; a completed step is
                // progress, so a long run is not charged for old recoveries.
                // A spent cut-off step is not progress, so it does not refill
                // the resume budget for subsequent corrections.
                if (chunk.type === "finish-step") {
                  currentStepToolCalls.clear();
                  pendingToolInputs.clear();
                  budget.rateLimit = 0;
                  if (!isCutOffStep) budget.idleResume = 0;
                  if (!hasNoUsage(chunk.usage)) budget.emptyFinish = 0;
                }

                if (
                  chunk.type === "finish" &&
                  !delegated &&
                  (opts.getPendingMessages ||
                    opts.getFinalResponseMessages ||
                    opts.getTurnContinuation)
                )
                  finish = chunk;
                else yield chunk;
              }
              if (streamError !== undefined) {
                // The tail is consumed but the SDK's finalization
                // (root-span end) settles with the response promise —
                // await it so the error never overtakes the span lifecycle.
                await Promise.resolve(originalStream.response).catch(() => {});
                throw streamError;
              }
              settlingTurn = true;
              await settleStepEffects?.();
              settlingTurn = false;
              if (finish) {
                const conditions = opts.stopWhen
                  ? Array.isArray(opts.stopWhen)
                    ? opts.stopWhen
                    : [opts.stopWhen]
                  : [];
                if (opts.getTurnContinuation) {
                  settlingTurn = true;
                  await originalStream.response;
                }
                const steps =
                  (opts as InternalStreamResponseOpts)[STREAM_STEPS] ?? [];
                const approvalHeld = steps
                  .at(-1)
                  ?.content.some(
                    (part) => part.type === "tool-approval-request",
                  );
                const stopped =
                  (
                    await Promise.all(
                      conditions.map((condition) => condition({ steps })),
                    )
                  ).some(Boolean) || primaryBudgetExhausted(opts);
                opts.abortSignal?.throwIfAborted();
                const pendingBeforeCandidate =
                  opts.getTurnContinuation &&
                  !approvalHeld &&
                  !stopped &&
                  (finish.finishReason === "stop" ||
                    finish.finishReason === "length")
                    ? ((await opts.getPendingMessages?.(true)) ?? [])
                    : undefined;
                opts.abortSignal?.throwIfAborted();
                const continuation = pendingBeforeCandidate?.length
                  ? {
                      action: "continue" as const,
                      messages: pendingBeforeCandidate,
                    }
                  : await opts.getTurnContinuation?.(
                      steps,
                      finish.finishReason,
                    );
                opts.abortSignal?.throwIfAborted();
                settlingTurn = false;
                if (
                  !approvalHeld &&
                  continuation?.action === "continue" &&
                  primaryBudgetExhausted(opts)
                )
                  throw new RunLimitError("Primary model call limit exhausted");
                const notifications =
                  approvalHeld || continuation?.action === "accept"
                    ? []
                    : continuation?.action === "continue"
                      ? continuation.messages
                      : (pendingBeforeCandidate ??
                        (!stopped &&
                        (finish.finishReason === "stop" ||
                          finish.finishReason === "length")
                          ? ((await opts.getPendingMessages?.(true)) ?? [])
                          : []));
                if (
                  continuation === undefined &&
                  !approvalHeld &&
                  !stopped &&
                  notifications.length === 0 &&
                  (finish.finishReason === "stop" ||
                    finish.finishReason === "length" ||
                    finish.finishReason === "other")
                ) {
                  notifications.push(
                    ...(opts.getFinalResponseMessages?.(
                      finish.finishReason,
                      finishDiagnostics(steps.at(-1), opts.model),
                    ) ?? []),
                  );
                }
                opts.abortSignal?.throwIfAborted();
                if (notifications.length) {
                  const continued = streamResponse({
                    ...opts,
                    messages: [
                      ...stripTrailingEmptyAssistantMessages(
                        messagesContainer.completed ??
                          messagesContainer.current,
                      ),
                      ...notifications,
                    ],
                  });
                  finalAttempt = continued;
                  continuedAfterSuccess = true;
                  for await (const chunk of continued.fullStream) {
                    yield chunk.type === "finish"
                      ? {
                          ...chunk,
                          totalUsage: combineUsage(
                            finish.totalUsage,
                            chunk.totalUsage,
                          ),
                        }
                      : chunk;
                  }
                } else yield finish;
              }
            } catch (caughtError) {
              // Shared across recursive compaction/recovery wrappers; preserve the original host error.
              if (
                settlingTurn ||
                (continuedAfterSuccess && opts.getTurnContinuation)
              )
                settlement.failure ??= { error: caughtError };
              const { failure } = settlement;
              if (failure) throw failure.error;
              // A tail-drain failure must not replace the provider error that
              // put the wrapper into drain mode.
              const error =
                streamError !== undefined ? streamError : caughtError;
              // Error-part runs complete normally inside the SDK, so nothing
              // sets the root generation span failed — mark it here (the
              // SDK's own thrown-error marking is guarded against below).
              generationSpans?.markFailed(error);

              const errorMessage =
                error instanceof Error ? error.message : String(error);

              // SDK RetryError can wrap a critical failure after a prior provider retry.
              await getInferenceRecorder(opts)?.flush();

              if (error instanceof EmptyProviderFinishError) {
                const attempt = ++budget.emptyFinish;
                const backoffMs = Math.min(
                  EMPTY_FINISH_BASE_DELAY_MS * 2 ** (attempt - 1),
                  EMPTY_FINISH_MAX_DELAY_MS,
                );
                const delayMs = Math.floor(
                  (backoffMs / 2) * (1 + Math.random()),
                );
                await getInferenceRecorder(opts)?.retry({
                  authority: "stream-empty-finish",
                  count: attempt,
                  maxRetries: MAX_EMPTY_FINISH_RETRIES,
                  delayMs,
                });
                log.warn("Retrying empty provider response", {
                  attempt,
                  maxRetries: MAX_EMPTY_FINISH_RETRIES,
                  delayMs,
                  finishReason: "other",
                  ...error.diagnostics,
                });
                await delay(delayMs, undefined, { signal: opts.abortSignal });
                opts.abortSignal?.throwIfAborted();
                let attemptSteps: StepResult<ToolSet>[] = [];
                try {
                  attemptSteps = await originalStream.steps;
                } catch (stepsError) {
                  if (
                    !(stepsError instanceof EmptyProviderFinishError) &&
                    !NoOutputGeneratedError.isInstance(stepsError)
                  )
                    throw stepsError;
                  if (messagesContainer.completedSteps?.length) {
                    attemptSteps = [...messagesContainer.completedSteps];
                  }
                }
                const history =
                  messagesContainer.completed ?? messagesContainer.current;
                const retriedStream = streamResponse({
                  ...opts,
                  ...(attemptSteps.length > 0
                    ? {
                        [TRANSPORT_RETRY_STEPS]: [
                          ...((opts as InternalStreamResponseOpts)[
                            TRANSPORT_RETRY_STEPS
                          ] ?? []),
                          ...attemptSteps,
                        ],
                      }
                    : {}),
                  messages:
                    history.length > 0
                      ? normalizeResumeMessages(history)
                      : undefined,
                });
                finalAttempt = retriedStream;
                recoveredAttemptSteps = attemptSteps;
                recoveredAttemptUsage =
                  attemptSteps.length > 0
                    ? await Promise.resolve(originalStream.totalUsage).catch(
                        () => undefined,
                      )
                    : undefined;
                continuedAfterTransportFailure = true;
                for await (const chunk of retriedStream.fullStream) {
                  yield chunk.type === "finish" && recoveredAttemptUsage
                    ? {
                        ...chunk,
                        totalUsage: combineUsage(
                          recoveredAttemptUsage,
                          chunk.totalUsage,
                        ),
                      }
                    : chunk;
                }
                return;
              }

              // Check context length FIRST — these should never be retried
              // as-is; the prompt must be reduced via summarization.
              const isCtxError =
                error instanceof InStreamCompactionRequired ||
                error instanceof CompactionRejectedError ||
                checkIfContextLengthError(error);
              if (
                opts.primaryModelOnly &&
                (!opts.runContextCompaction || !isCtxError)
              )
                throw error;

              // A latched persistence failure is terminal: retrying would
              // dispatch a turn whose context was never durably committed.
              if (
                error instanceof RunPersistenceError ||
                error instanceof RunLimitError ||
                error instanceof RunControlInterruption
              ) {
                throw error;
              }

              const incomplete = isIncompleteModelStreamError(error);
              const connectionReset = isStreamTransportError(error);
              const transportInterruption =
                isStreamIdleTimeoutError(error) ||
                incomplete ||
                connectionReset;
              if (transportInterruption && delegated) throw error;
              try {
                if (transportInterruption) await drainIdleStream?.(error);
              } finally {
                if (opts.getTurnContinuation) await settleConsumption();
                checkSettlement();
              }
              if (
                transportInterruption &&
                !incomplete &&
                upstream?.providerFinished
              )
                throw error;
              if (
                opts.abortSignal?.aborted ||
                (incomplete && currentStepToolCalls.size > 0)
              )
                throw error;

              let attemptSteps: StepResult<ToolSet>[] = [];
              if (connectionReset) {
                try {
                  attemptSteps = await originalStream.steps;
                } catch (error) {
                  if (
                    !NoOutputGeneratedError.isInstance(error) ||
                    currentStepToolCalls.size > 0
                  )
                    throw error;
                }
              }
              const recoverySteps = [
                ...((opts as InternalStreamResponseOpts)[
                  TRANSPORT_RETRY_STEPS
                ] ?? []),
                ...attemptSteps,
              ];
              const accumulatedSteps = (opts as InternalStreamResponseOpts)[
                STREAM_STEPS
              ];
              const logicalSteps = accumulatedSteps?.length
                ? accumulatedSteps
                : recoverySteps;
              const interruptedInputs: TextStreamPart<ToolSet>[] = [
                ...pendingToolInputs,
              ].map(([toolCallId, toolName]) => ({
                type: "tool-result",
                toolCallId,
                toolName,
                input: {},
                output: {
                  type: "error-text",
                  value: "Model stream interrupted before tool execution",
                },
              }));
              let resumeMessages = messagesContainer.current;
              if (connectionReset && currentStepToolCalls.size > 0) {
                const completed = messagesContainer.completed;
                const results = new Set(
                  completed?.flatMap((message) =>
                    message.role === "tool"
                      ? message.content
                          .filter((part) => part.type === "tool-result")
                          .map((part) => part.toolCallId)
                      : [],
                  ),
                );
                // A missing result leaves the tool's side effects ambiguous; never replay it.
                if (
                  !completed ||
                  [...currentStepToolCalls].some((id) => !results.has(id))
                )
                  throw error;
                resumeMessages = projectFailedToolCalls(
                  completed,
                  attemptSteps.flatMap((step) => step.toolCalls),
                );
              }
              if (connectionReset && opts.stopWhen) {
                const conditions = Array.isArray(opts.stopWhen)
                  ? opts.stopWhen
                  : [opts.stopWhen];
                const stopped = (
                  await Promise.all(
                    conditions.map((condition) =>
                      condition({ steps: logicalSteps }),
                    ),
                  )
                ).some(Boolean);
                if (stopped) {
                  if (currentStepToolCalls.size === 0) throw error;
                  yield* interruptedInputs;
                  yield* errorTail;
                  return;
                }
              }

              // Resume interrupted transport from accumulated messages after drain.
              if (
                !isCtxError &&
                transportInterruption &&
                budget.idleResume < MAX_IDLE_RESUME_RETRIES &&
                messagesContainer.current.length > 0
              ) {
                const nextIdleCount = ++budget.idleResume;
                await getInferenceRecorder(opts)?.retry({
                  authority: connectionReset
                    ? "stream-transport"
                    : incomplete
                      ? "stream-incomplete"
                      : "stream-idle",
                  count: nextIdleCount,
                  maxRetries: MAX_IDLE_RESUME_RETRIES,
                  delayMs: 0,
                });
                // Surfaced on silent sub-agents too when stream-debugging.
                if (!silent || STREAM_DEBUG) {
                  log.warn(
                    `Stream interrupted (attempt ${nextIdleCount}/${MAX_IDLE_RESUME_RETRIES}), resuming with ${messagesContainer.current.length} messages: ${errorMessage}`,
                  );
                }

                yield* interruptedInputs;
                const retriedStream = streamResponse({
                  ...opts,
                  messages: normalizeResumeMessages(resumeMessages),
                  ...(connectionReset
                    ? { [TRANSPORT_RETRY_STEPS]: [...logicalSteps] }
                    : {}),
                });
                continuedAfterTransportFailure = connectionReset;
                recoveredAttemptSteps = attemptSteps;
                recoveredAttemptUsage = attemptSteps.reduce<
                  LanguageModelUsage | undefined
                >(
                  (total, step) =>
                    total ? combineUsage(total, step.usage) : step.usage,
                  undefined,
                );
                finalAttempt = retriedStream;

                for await (const chunk of retriedStream.fullStream) {
                  yield connectionReset &&
                  recoveredAttemptUsage &&
                  chunk.type === "finish"
                    ? {
                        ...chunk,
                        totalUsage: combineUsage(
                          recoveredAttemptUsage,
                          chunk.totalUsage,
                        ),
                      }
                    : chunk;
                }
                return;
              }

              // Rate limits share one budget across the stream and its compaction.
              const retryRateLimited = async function* (
                rateLimitError: unknown,
                history: ModelMessage[],
              ): AsyncGenerator<TextStreamPart<ToolSet>, boolean> {
                if (!checkIfRateLimitError(rateLimitError)) return false;
                const recorder = getInferenceRecorder(opts);
                if (
                  !budget.onFallback &&
                  shouldSwitchToFallback(opts, budget.rateLimit)
                ) {
                  await recorder?.retry({
                    authority: "stream-rate-limit",
                    count: budget.rateLimit + 1,
                    maxRetries: MAX_RATE_LIMIT_RETRIES,
                    delayMs: 0,
                    fallbackModel: opts.fallbackModel,
                  });
                  logModelFallback(opts, rateLimitError);
                  // The fallback gets the full rate-limit budget of its own.
                  budget.rateLimit = 0;
                  budget.onFallback = true;
                } else if (budget.rateLimit < MAX_RATE_LIMIT_RETRIES) {
                  const nextRetryCount = ++budget.rateLimit;
                  const backoffMs = Math.min(
                    1000 * 2 ** (nextRetryCount - 1),
                    30000,
                  );
                  const delayMs = Math.floor(
                    (backoffMs / 2) * (1 + Math.random()),
                  );
                  await recorder?.retry({
                    authority: "stream-rate-limit",
                    count: nextRetryCount,
                    maxRetries: MAX_RATE_LIMIT_RETRIES,
                    delayMs,
                  });

                  if (!silent) {
                    log.warn(
                      `Rate limit error (attempt ${nextRetryCount}/${MAX_RATE_LIMIT_RETRIES}), waiting ${delayMs}ms: ${rateLimitError instanceof Error ? rateLimitError.message : String(rateLimitError)}`,
                    );
                  }

                  await delay(delayMs, undefined, {
                    signal: opts.abortSignal,
                  });
                  if (opts.abortSignal?.aborted) {
                    throw (
                      opts.abortSignal.reason ??
                      new DOMException(
                        "The operation was aborted.",
                        "AbortError",
                      )
                    );
                  }
                } else {
                  return false;
                }

                const retriedStream = streamResponse({
                  ...opts,
                  messages:
                    history.length > 0
                      ? normalizeResumeMessages(history)
                      : undefined,
                });

                finalAttempt = retriedStream;

                for await (const chunk of retriedStream.fullStream) {
                  yield chunk;
                }
                return true;
              };

              if (
                !isCtxError &&
                (yield* retryRateLimited(error, messagesContainer.current))
              )
                return;

              if (isCtxError) {
                // The stream's own history: `response.messages` below holds only generated turns.
                const streamHistory = messagesContainer.current;
                let currentMessages: ModelMessage[] =
                  error instanceof InStreamCompactionRequired
                    ? error.fitted.messages
                    : messagesContainer.current;
                if (!(error instanceof InStreamCompactionRequired)) {
                  try {
                    const response = await originalStream.response;
                    if (response.messages && response.messages.length > 0) {
                      currentMessages = response.messages as ModelMessage[];
                    }
                  } catch {
                    // Fall back to container messages.
                  }
                }

                const fitted =
                  error instanceof InStreamCompactionRequired
                    ? error.fitted
                    : fitMessagesToContext(currentMessages, {
                        contextWindow: getContextWindow(
                          opts.model,
                          opts.authConfig?.customProviders,
                          opts.authConfig?.hoonifyModels,
                          opts.authConfig?.ollama,
                        ),
                        maxOutputTokens: streamOutputTokenLimit(opts),
                        system: applySequentialToolCallPolicy(
                          opts.system,
                          opts.tools,
                          opts.model,
                        ),
                        tools: opts.tools,
                        sessionPath: opts.sessionPath,
                        clearedToolResults:
                          opts._compaction?.clearedToolResults,
                        onCleared: opts.onResultsCleared,
                        telemetry: {
                          trigger: "context_overflow",
                          model: opts.model,
                          sessionId: opts.sessionId,
                          restartDepth: opts._restartDepth,
                          previous: opts._compaction?.last,
                        },
                      });

                if (fitted.compaction && opts._compaction)
                  opts._compaction.last = fitted.compaction;

                messagesContainer.current = fitted.messages;

                // Track depth across the reactive paths so that a failed
                // fitted retry CONTRIBUTES to the Layer 3 budget too.
                // Without this, a failed retry's increment is "lost" on
                // fall-through (Layer 3 reads outer `opts._restartDepth`,
                // not the post-retry value) and recovery can burn close
                // to double the intended provider calls before
                // `MAX_RESTART_DEPTH` finally trips.
                let postReactiveDepth = opts._restartDepth ?? 0;

                if (
                  !(error instanceof CompactionRejectedError) &&
                  fitted.fitsBudget &&
                  fitted.modified
                ) {
                  if (!silent) {
                    log.warn(
                      `Context length error — refitted to ~${fitted.estimatedInputTokens} tokens, retrying`,
                    );
                  }
                  try {
                    // Bump `_restartDepth` so a tokenizer-drift loop where
                    // every reactive retry trips the same provider rejection
                    // (fitsBudget=true by our estimator, still rejected by
                    // the provider) eventually exhausts the depth bound at
                    // the top of `streamResponse` instead of looping
                    // forever. Without this, only Layer-3 escalation
                    // increments depth and a drift-driven loop can burn
                    // arbitrarily many failed provider calls.
                    await recordContextRestart(postReactiveDepth + 1, opts);
                    const retried = streamResponse({
                      ...opts,
                      messages: normalizeResumeMessages(fitted.messages),
                      _restartDepth: postReactiveDepth + 1,
                    });
                    finalAttempt = retried;
                    for await (const chunk of retried.fullStream) {
                      yield chunk;
                    }
                    return;
                  } catch (retryError) {
                    const failure = (opts as InternalStreamResponseOpts)[
                      STREAM_SETTLEMENT
                    ]?.failure;
                    if (failure) throw failure.error;
                    // Always propagate the typed terminal error and
                    // cancellations — these MUST escape the cascade
                    // immediately. Currently `ContextLengthExhaustedError`
                    // propagates only by accident (its message
                    // "Context-length recovery exhausted…" uses a hyphen
                    // that doesn't match any `checkIfContextLengthError`
                    // pattern); the explicit `instanceof` and abort
                    // checks are defensive against a future message-text
                    // tweak that would otherwise silently swallow
                    // recovery exhaustion. Mirrors the Layer 3
                    // `summarizeError` catch below for symmetry.
                    if (
                      retryError instanceof ContextLengthExhaustedError ||
                      (retryError instanceof Error &&
                        retryError.name === "AbortError") ||
                      opts.abortSignal?.aborted ||
                      !checkIfContextLengthError(retryError)
                    ) {
                      throw retryError;
                    }
                    // Account for the depth slot the failed retry just
                    // consumed so the Layer 3 paths below don't grant a
                    // fresh budget on top of the already-spent cycle.
                    postReactiveDepth += 1;
                  }
                }

                // Layer 3: full summarization. Wrapped because
                // `summarizeConversation` itself calls `generateText` and
                // can throw — fall back to a minimal-context restart.
                const messagesForSummary = messagesContainer.current;
                if (!silent) {
                  log.warn(
                    `Context length error — summarizing ${messagesForSummary.length} messages`,
                  );
                }

                try {
                  if (error instanceof CompactionRejectedError) throw error;
                  const summarizationStream = createSummarizationStream(
                    messagesForSummary,
                    {
                      ...opts,
                      _restartDepth: postReactiveDepth,
                      _compactionTrigger:
                        error instanceof InStreamCompactionRequired
                          ? "proactive"
                          : "context_overflow",
                      _proactiveSummaryMayFit:
                        error instanceof InStreamCompactionRequired &&
                        error.fitted.fitsBudget,
                    },
                    model,
                  );
                  finalAttempt = summarizationStream;
                  for await (const chunk of summarizationStream.fullStream) {
                    yield chunk;
                  }
                } catch (summarizeError) {
                  const failure = (opts as InternalStreamResponseOpts)[
                    STREAM_SETTLEMENT
                  ]?.failure;
                  if (failure) throw failure.error;
                  // Fall through to minimal restart for context or rejected-summary
                  // errors. For everything else — auth failures, network
                  // errors, abort signals, the typed terminal
                  // `ContextLengthExhaustedError`, or non-`Error` throws —
                  // propagate immediately. Without this, an aborted call
                  // would spawn a new provider request, and a transient
                  // auth failure would burn an extra cycle that fails
                  // identically.
                  if (
                    opts.primaryModelOnly ||
                    summarizeError instanceof ContextLengthExhaustedError ||
                    (summarizeError instanceof Error &&
                      summarizeError.name === "AbortError") ||
                    opts.abortSignal?.aborted
                  ) {
                    throw summarizeError;
                  }
                  const summaryOverflowed =
                    checkIfContextLengthError(summarizeError) ||
                    summarizeError instanceof CompactionRejectedError;
                  // Without a fallback a throttled summary fails as it always has.
                  const sharesFallbackBudget =
                    opts.fallbackModel !== undefined || budget.onFallback;
                  if (
                    !summaryOverflowed &&
                    sharesFallbackBudget &&
                    (yield* retryRateLimited(summarizeError, streamHistory))
                  )
                    return;
                  if (!summaryOverflowed) throw summarizeError;
                  if (!silent) {
                    const sumMsg =
                      summarizeError instanceof Error
                        ? summarizeError.message
                        : String(summarizeError);
                    log.warn(
                      `Layer 3 summarization failed (${sumMsg}). Falling back to minimal-context restart.`,
                    );
                  }
                  const minimalPrompt =
                    typeof opts.prompt === "string" && opts.prompt.length > 0
                      ? opts.prompt.slice(0, 4_000)
                      : MINIMAL_RESTART_PROMPT;
                  const {
                    latestUser: tail,
                    pinned,
                    pinnedToolCallIds,
                  } = splitResumeHistory(messagesForSummary, opts.harness);
                  // An untruncated restart prompt already resends the latest user message.
                  const latestUser =
                    tail?.content === minimalPrompt ? undefined : tail;
                  const resumeMessages = resumeMessagesWithPinned(
                    minimalPrompt,
                    { latestUser, pinned },
                    opts,
                    postReactiveDepth + 1,
                  );
                  const restartMessages = resumeMessages ?? [
                    { role: "user" as const, content: minimalPrompt },
                  ];
                  opts.onSummarized?.({
                    kind: "reset",
                    summary: "",
                    pinnedToolCallIds,
                    prompt: minimalPrompt,
                    replayedLatestUser: latestUser !== undefined,
                  });
                  const reset = beginCompaction("reset", {
                    trigger: "summary_overflow",
                    model: opts.model,
                    sessionId: opts.sessionId,
                    restartDepth: postReactiveDepth,
                    previous: opts._compaction?.last,
                  });
                  reset?.capture("before", () => ({
                    messages: messagesForSummary,
                    system: opts.system,
                    prompt: opts.prompt,
                  }));
                  reset?.measure(
                    "before",
                    () => estimateMessageTokens(messagesForSummary),
                    messagesForSummary.length,
                  );
                  reset?.measure(
                    "after",
                    () => estimateMessageTokens(restartMessages),
                    restartMessages.length,
                  );
                  reset?.capture("after", () => ({
                    messages: restartMessages,
                    system: opts.system,
                  }));
                  reset?.finish("completed");
                  if (reset && opts._compaction)
                    opts._compaction.last = reset.link;
                  await recordContextRestart(postReactiveDepth + 1, opts);
                  const fallback = streamResponse({
                    ...opts,
                    prompt: minimalPrompt,
                    messages: resumeMessages,
                    _restartDepth: postReactiveDepth + 1,
                  });
                  finalAttempt = fallback;
                  for await (const chunk of fallback.fullStream) {
                    yield chunk;
                  }
                }
              } else {
                if (!silent) {
                  log.error("Non-recoverable stream error, re-throwing", {
                    error: errorMessage,
                  });
                }
                throw error;
              }
            } finally {
              try {
                await settleConsumption();
              } finally {
                settleAttempts();
              }
            }
          })();
        }
        return wrappedStream;
      }

      if (prop === "textStream" && !delegated) {
        return NodeReadableStream.from(
          (async function* () {
            try {
              yield* originalStream.textStream;
            } finally {
              await settleConsumption();
            }
          })(),
        );
      }
      const value = (
        originalStream as unknown as Record<string | symbol, unknown>
      )[prop];
      if (!isPromiseLike(value)) return value;
      // Recovery only happens while `fullStream` is consumed, so a result read
      // without it belongs to the original attempt.
      const fromFinalAttempt = (original: () => unknown) =>
        consumptionStarted
          ? attemptsSettled.then(async () => {
              if (
                (continuedAfterSuccess || continuedAfterTransportFailure) &&
                prop === "steps"
              )
                return [
                  ...(continuedAfterTransportFailure
                    ? recoveredAttemptSteps
                    : await originalStream.steps),
                  ...(await finalAttempt.steps),
                ];
              if (
                (continuedAfterSuccess || continuedAfterTransportFailure) &&
                prop === "totalUsage"
              )
                return continuedAfterTransportFailure
                  ? recoveredAttemptUsage
                    ? combineUsage(
                        recoveredAttemptUsage,
                        await finalAttempt.totalUsage,
                      )
                    : finalAttempt.totalUsage
                  : combineUsage(
                      await originalStream.totalUsage,
                      await finalAttempt.totalUsage,
                    );
              return finalAttempt === originalStream
                ? original()
                : (finalAttempt as unknown as Record<string | symbol, unknown>)[
                    prop
                  ];
            })
          : original();
      const result = Promise.resolve(value).then(
        (resolved) => fromFinalAttempt(() => resolved),
        (rejected) => fromFinalAttempt(() => Promise.reject(rejected)),
      );
      return prop === "text"
        ? result.finally(async () => {
            if (consumptionStarted) checkSettlement();
            else await settleConsumption();
          })
        : result;
    },
  };

  return new Proxy(originalStream, handler);
}

export type ModelInputModality = "text" | "image" | "video" | "audio" | "file";

// Available models with names
export interface ModelInfo {
  id: AIModel;
  name: string;
  provider: AIModelProvider;
  contextLength?: number;
  inputModalities?: readonly ModelInputModality[];
  /**
   * Input modalities accepted inside tool-result blocks when narrower than
   * `inputModalities`. Defaults to `inputModalities` when omitted.
   */
  toolResultModalities?: readonly ModelInputModality[];
}

/**
 * Whether the model accepts image content blocks. Reads `inputModalities` from
 * the model catalog so unknown models fail closed as text-only.
 */
export function modelSupportsImages(modelId: string): boolean {
  if (!modelId) return false;
  return getModelInfo(modelId).inputModalities?.includes("image") ?? false;
}

/**
 * Whether the model accepts image blocks inside tool-result messages (such as
 * `computer_use` screenshots). Reads `toolResultModalities` when declared on
 * `ModelInfo`, falling back to `inputModalities`.
 */
export function modelSupportsToolResultImages(modelId: string): boolean {
  if (!modelId) return false;
  const info = getModelInfo(modelId);
  const modalities = info.toolResultModalities ?? info.inputModalities;
  return modalities?.includes("image") ?? false;
}

export function modelRequiresThinking(modelId: string): boolean {
  return getReasoningCapabilities(modelId).alwaysOn ?? false;
}

export function modelSupportsThinking(modelId: string): boolean {
  const cap = getReasoningCapabilities(modelId);
  return (
    cap.control !== "none" &&
    (!!cap.thinking || modelId.startsWith("anthropic/claude-"))
  );
}

export function modelSupportsAdaptiveThinking(modelId: string): boolean {
  return getReasoningCapabilities(modelId).thinking === "adaptive";
}

export function modelSupportsOpenAIReasoning(modelId: string): boolean {
  const cap = getReasoningCapabilities(modelId);
  return (
    cap.control === "effort" &&
    !modelSupportsThinking(modelId) &&
    cap.transport !== "google"
  );
}

export function modelRequiresReasoning(modelId: string): boolean {
  const cap = getReasoningCapabilities(modelId);
  return (
    modelId === CONCENTRATE_GLM_5_3_MODEL_ID ||
    (cap.transport === "bedrock" && !cap.thinking && !!cap.alwaysOn)
  );
}

export function getOpenAIReasoningEfforts(
  modelId: string,
): OpenAIReasoningEffort[] {
  return modelSupportsOpenAIReasoning(modelId)
    ? ([
        ...getReasoningCapabilities(modelId).efforts,
      ] as OpenAIReasoningEffort[])
    : [];
}

export function normalizeOpenAIReasoningEffort(
  modelId: string,
  effort?: OpenAIReasoningEffort | null,
): OpenAIReasoningEffort | undefined {
  if (!modelSupportsOpenAIReasoning(modelId)) return undefined;
  const setting = resolveReasoningSetting(modelId, {
    openAIReasoningEffort: effort,
  });
  return setting === "default"
    ? undefined
    : (setting as OpenAIReasoningEffort | undefined);
}

export type { ReasoningProviderOptions } from "./reasoning";

export function mergeProviderOptions(
  ...options: Array<ReasoningProviderOptions | undefined>
): ReasoningProviderOptions | undefined {
  if (options.every((value) => value === undefined)) return undefined;
  const merged: ReasoningProviderOptions = {};
  for (const option of options) {
    for (const [provider, value] of Object.entries(option ?? {})) {
      merged[provider] = { ...merged[provider], ...value };
    }
  }
  return merged;
}

export type OpenRouterProviderOptions = {
  openrouter?: {
    provider?:
      | {
          only: ["z-ai"];
          allow_fallbacks: false;
        }
      | {
          order: ["z-ai"];
          allow_fallbacks: true;
          require_parameters: true;
        };
    cache_control?: { type: "ephemeral" };
  };
};

function isZaiPinnedModel(model: AIModel): boolean {
  return model === "z-ai/glm-5.2" || model === "z-ai/glm-5.3";
}

/**
 * Anthropic caching engages only on an explicit `cache_control` marker, and
 * OpenRouter takes it as a request-level directive rather than the per-message
 * breakpoint `cacheBreakpointFor` emits for the native and Bedrock paths. With
 * no marker the whole prompt is re-processed every step, which is how every
 * `anthropic/*` id ran at a 0% cache hit rate. Other OpenRouter authors are
 * left alone: Z.AI caches implicitly and the directive is Anthropic-only.
 */
function isAnthropicOpenRouterModel(model: AIModel): boolean {
  return model.startsWith("anthropic/");
}

const ANTHROPIC_OPENROUTER_CACHE: OpenRouterProviderOptions = {
  openrouter: { cache_control: { type: "ephemeral" } },
};

export function buildOpenRouterProviderOptions(
  model: AIModel,
): OpenRouterProviderOptions | undefined {
  if (isAnthropicOpenRouterModel(model)) return ANTHROPIC_OPENROUTER_CACHE;
  if (!isZaiPinnedModel(model)) return undefined;
  return {
    openrouter: {
      provider: {
        only: ["z-ai"],
        allow_fallbacks: false,
      },
    },
  };
}

/**
 * Z.AI's endpoint is the only `z-ai/*` provider that does not advertise
 * `structured_outputs`, so under the hard pin above `response_format` is a soft
 * preference and nothing enforces the schema. Prefer Z.AI, but require an
 * endpoint that enforces it rather than silently returning unparseable output.
 */
export function buildOpenRouterStructuredProviderOptions(
  model: AIModel,
): OpenRouterProviderOptions | undefined {
  if (isAnthropicOpenRouterModel(model)) return ANTHROPIC_OPENROUTER_CACHE;
  if (!isZaiPinnedModel(model)) return undefined;
  return {
    openrouter: {
      provider: {
        order: ["z-ai"],
        allow_fallbacks: true,
        require_parameters: true,
      },
    },
  };
}

export function buildReasoningProviderOptions(
  model: AIModel,
  opts: {
    reasoning?: ReasoningSetting;
    enableThinking?: boolean;
    thinkingEffort?: ThinkingEffort | null;
    openAIReasoningEffort?: OpenAIReasoningEffort | null;
    customProviders?: import("../config/customProviders").CustomProviders;
    maxOutputTokens?: number;
  },
): ReasoningProviderOptions | undefined {
  const setting = resolveReasoningSetting(model, opts);
  return setting === undefined
    ? undefined
    : buildModelReasoningOptions(model, setting, opts);
}

export type AgentHarness = "general";

/**
 * A context reset the resumed stream continues from: a `summary` of the
 * dropped history, or a `reset` that kept none of it. Pinned calls are the
 * approved/denied calls replayed verbatim after it.
 */
export interface ContextCompaction {
  kind: "summary" | "reset";
  summary: string;
  pinnedToolCallIds: string[];
  /** The user message sent in place of the dropped history; absent from compactions recorded before it was kept. */
  prompt?: string;
  /** Whether the restart resent the latest user message after the prompt; absent from compactions recorded before it was kept. */
  replayedLatestUser?: boolean;
}

/** Cache token metrics extracted from Anthropic providerMetadata */
export interface CacheMetrics {
  cacheReadInputTokens: number;
  cacheCreationInputTokens: number;
}

export interface StreamResponseOpts {
  /**
   * Opts into the general agent harness's context handling: the latest user
   * message is replayed verbatim after a compaction under the shared resume
   * notice, a compaction summarizes under its own instruction, and the step
   * cap spans compaction and retry restarts. Unset keeps the default shapes.
   */
  harness?: AgentHarness;
  /** Disables model repair and general recovery; compaction requires explicit admission. */
  primaryModelOnly?: boolean;
  /**
   * Model this stream moves to, for the rest of the stream, once `model` is
   * still rate limited or overloaded after two retries. Unset keeps retrying
   * `model` alone.
   */
  fallbackModel?: AIModel;
  runContextCompaction?: <T>(work: () => Promise<T>) => Promise<T>;
  /** Session-local working state restored after compaction. */
  getContinuationContext?: () => string;
  onInvalidToolCall?: (name: string) => void;
  prompt: string;
  system?: string;
  model: AIModel;
  /** Drain asynchronous tool notifications; wait only when the model has no immediate work. `finalStep` is set before the step the stop conditions make the last. */
  getPendingMessages?: (
    wait: boolean,
    finalStep?: boolean,
  ) => Promise<ModelMessage[]>;
  /** An awaited host boundary after the provider stream settles, including explicit stop conditions. */
  getTurnContinuation?: (
    steps: readonly StepResult<ToolSet>[],
    finishReason: FinishReason,
  ) => Promise<
    | { action: "accept" }
    | { action: "continue"; messages: ModelMessage[] }
    | undefined
  >;
  /** Bounded structured-output correction after a natural or truncated ending. */
  getFinalResponseMessages?: (
    finishReason: "stop" | "length" | "other",
    diagnostics: ReturnType<typeof finishDiagnostics>,
  ) => ModelMessage[];
  messages?: Array<ModelMessage>;
  /** Tools the model may call on the step the stop conditions make its last. */
  finalStepTools?: string[];
  remainingPrimarySteps?: () => number;
  stopWhen?:
    | StopCondition<NoInfer<ToolSet>>
    | StopCondition<NoInfer<ToolSet>>[];
  toolChoice?: ToolChoice<ToolSet>;
  tools?: ToolSet;
  onStepFinish?: (
    step: Parameters<StreamTextOnStepFinishCallback<ToolSet>>[0] & {
      /** Context limit used for this call; synthetic usage events may omit it. */
      contextWindow?: number;
    },
  ) => ReturnType<StreamTextOnStepFinishCallback<ToolSet>>;
  /** Provider middleware applied only to this stream's model calls. */
  languageModelMiddleware?: LanguageModelMiddleware | LanguageModelMiddleware[];
  /** Explicit undefined clears an inherited recorder for an unrecorded child. */
  inferenceRecorder?: InferenceRecorder;
  /** Per-run usage recorder; when set it replaces the global usage callback for this stream. */
  usageRecorder?: UsageRecorder;
  abortSignal?: AbortSignal;
  activeTools?: string[];
  silent?: boolean;
  authConfig?: AIAuthConfig;
  onFinish?: StreamTextOnFinishCallback<ToolSet>;
  /**
   * Called when the context window overflows and the conversation is
   * summarized. Callers should use this to discard stale message history
   * so that subsequent persistence writes only include the summary +
   * new messages (not the full pre-summarization history).
   */
  onSummarized?: (compaction: ContextCompaction) => void;
  /** Told each tool result cleared to free context and the text sent in its place, once, when it is decided. */
  onResultsCleared?: (cleared: ClearedToolResult[]) => void;
  /** Effective system prompt after model policy, before provider cache formatting; re-entry may report it again. */
  onSystemPromptPrepared?: (system: string) => void;
  /** The fitted context and prior generated-message count for transcript writers. */
  onContextPrepared?: (context: {
    messages: ModelMessage[];
    responseMessageOffset: number;
  }) => void;
  /**
   * Deprecated host shim: fires only when a cache counter is `> 0`.
   * Apex internals read cache from {@link normalizeStepUsage} on the step.
   */
  onCacheMetrics?: (metrics: CacheMetrics) => void;
  /** Enable extended thinking for supported models (Anthropic Claude 3.7+) */
  enableThinking?: boolean;
  /**
   * Adaptive-thinking effort hint for Anthropic models that support it
   * (Opus/Sonnet 4.6+). Ignored where unsupported; model defaults to `high`.
   */
  thinkingEffort?: ThinkingEffort | null;
  /** OpenAI reasoning effort for GPT/o-series reasoning models. */
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;
  /** Session root path — used by context management layers to persist truncated tool results */
  sessionPath?: string;
  /** Session id (`ses_…`) of the agent making this call; stamped onto AI-span telemetry so traces are filterable by session. */
  sessionId?: string;
  /**
   * Opt-in durable context authority for recorded runs. Turn-0 base and each
   * step's cumulative context are checkpointed before selection/dispatch;
   * unset → legacy behavior, no persistence.
   */
  contextRecorder?: RunContextRecorder;
  /**
   * Internal: recovery-recursion depth. Bumped at each summarize → resume
   * boundary; throws `ContextLengthExhaustedError` past `MAX_RESTART_DEPTH`.
   */
  _restartDepth?: number;
  /** Shared only by continuations of this stream, never across agents. */
  _compaction?: { last?: CompactionLink; clearedToolResults?: Set<string> };
  _compactionTrigger?: CompactionTrigger;
  _proactiveSummaryMayFit?: boolean;
  _proactiveSummaryFailures?: number;
  _initialPrompt?: string;
}

function finishDiagnostics(
  step: StepResult<ToolSet> | undefined,
  model: AIModel,
) {
  const rawFinishReason = step?.rawFinishReason;
  return {
    model,
    rawFinishReason:
      rawFinishReason && /^[a-z0-9_.:-]{1,64}$/i.test(rawFinishReason)
        ? rawFinishReason
        : null,
    inputTokens: step?.usage.inputTokens ?? null,
    outputTokens: step?.usage.outputTokens ?? null,
    totalTokens: step?.usage.totalTokens ?? null,
  };
}

const NATIVE_STREAM_RECOVERY = Symbol("native-stream-recovery");

interface NativeStreamRecovery {
  modelId: AIModel;
  model: ReturnType<typeof getProviderModel>;
  run<T>(fn: () => T): T;
}

const STREAM_RETRY_BUDGET = Symbol("stream-retry-budget");

/** Shared by every re-entry of one logical stream; never across agents. */
interface StreamRetryBudget {
  rateLimit: number;
  idleResume: number;
  emptyFinish: number;
  /** Set once the stream has moved to its fallback model; every re-entry, from any wrapper, then runs on it. */
  onFallback?: boolean;
}

/** Steps completed by every re-entry of one logical stream, so stop conditions span restarts. */
const STREAM_STEPS = Symbol("stream-steps");
const STREAM_SETTLEMENT = Symbol("stream-settlement");
const TRANSPORT_RETRY_STEPS = Symbol("transport-retry-steps");

function primaryBudgetExhausted(opts: StreamResponseOpts): boolean {
  return (opts.remainingPrimarySteps?.() ?? Infinity) <= 0;
}

function assertPrimaryBudget(opts: StreamResponseOpts): void {
  if (primaryBudgetExhausted(opts))
    throw new RunLimitError("Primary model call limit exhausted");
}

/** Open `getPendingMessages(true)` waits across every re-entry of one logical stream. */
const PENDING_MESSAGE_WAITS = Symbol("pending-message-waits");

type InternalStreamResponseOpts = StreamResponseOpts & {
  [PENDING_MESSAGE_WAITS]?: { open: number };
  [NATIVE_STREAM_RECOVERY]?: NativeStreamRecovery;
  [STREAM_RETRY_BUDGET]?: StreamRetryBudget;
  [STREAM_STEPS]?: StepResult<ToolSet>[];
  [STREAM_SETTLEMENT]?: { failure?: { error: unknown } };
  [TRANSPORT_RETRY_STEPS]?: StepResult<ToolSet>[];
};

/** Evaluates each condition over the steps earlier re-entries already completed plus this stream's. */
function spanningPriorSteps(
  stopWhen: StreamResponseOpts["stopWhen"],
  priorSteps: StepResult<ToolSet>[],
): StopCondition<ToolSet>[] {
  const conditions = Array.isArray(stopWhen)
    ? stopWhen
    : [stopWhen ?? stepCountIs(1)];
  if (stopWhen === undefined || priorSteps.length === 0) return conditions;
  return conditions.map(
    (condition): StopCondition<ToolSet> =>
      ({ steps }) =>
        condition({ steps: [...priorSteps, ...steps] }),
  );
}

/** Probes the stop conditions with one more step, true when the next step is the last allowed. */
async function isFinalStep(
  stopWhen: StreamResponseOpts["stopWhen"],
  priorSteps: StepResult<ToolSet>[],
  steps: StepResult<ToolSet>[],
  hostContinuation: boolean,
): Promise<boolean> {
  const last =
    steps.at(-1) ?? (hostContinuation ? priorSteps.at(-1) : undefined);
  if (stopWhen === undefined || !last) return false;
  const probe = [...steps, last];
  const results = await Promise.all(
    spanningPriorSteps(stopWhen, priorSteps).map((condition) =>
      condition({ steps: probe }),
    ),
  );
  return results.some(Boolean);
}

function isPromiseLike(value: unknown): value is PromiseLike<unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

/**
 * A summarized or continued turn runs inside its parent stream, so its idle
 * inbox wait is a silence every wrapper above it would misread as a stall.
 * Counting open waits on the shared opts lets each wrapper pause its idle timer.
 */
function trackPendingMessageWaits(
  opts: StreamResponseOpts,
): StreamResponseOpts {
  const internal = opts as InternalStreamResponseOpts;
  const getPendingMessages = opts.getPendingMessages;
  if (!getPendingMessages || internal[PENDING_MESSAGE_WAITS]) return opts;
  const waits = { open: 0 };
  return {
    ...opts,
    [PENDING_MESSAGE_WAITS]: waits,
    getPendingMessages: async (wait, finalStep) => {
      if (!wait) return getPendingMessages(wait, finalStep);
      waits.open++;
      try {
        return await getPendingMessages(wait, finalStep);
      } finally {
        waits.open--;
      }
    },
  } as InternalStreamResponseOpts;
}

function isWaitingForPendingMessages(opts: StreamResponseOpts): boolean {
  return (
    ((opts as InternalStreamResponseOpts)[PENDING_MESSAGE_WAITS]?.open ?? 0) > 0
  );
}

export function streamResponse(
  opts: StreamResponseOpts,
): StreamTextResult<ToolSet, never> {
  opts = trackPendingMessageWaits({
    ...opts,
    inferenceRecorder: getInferenceRecorder(opts),
  });
  return runWithInferenceRecorder(opts.inferenceRecorder, () => {
    const recovery = (opts as InternalStreamResponseOpts)[
      NATIVE_STREAM_RECOVERY
    ];
    if (recovery) {
      return recovery.run(() => streamResponseWithinOperation(opts, recovery));
    }
    return streamResponseWithinOperation(opts);
  });
}

function streamResponseWithinOperation(
  opts: StreamResponseOpts,
  nativeRecovery?: NativeStreamRecovery,
): StreamTextResult<ToolSet, never> {
  const compactionState = opts._compaction ?? {};
  compactionState.clearedToolResults ??= new Set();
  // One effective tool selection per stream, before any fitting: proactive
  // fit, provider schemas, execution, repair, and every continuation path
  // below spread this same opts object, so they must all see the filtered
  // map. Re-entry is identity (`activeTools` already consumed).
  opts = {
    ...opts,
    _initialPrompt: opts._initialPrompt ?? opts.prompt,
    _compaction: compactionState,
    // `activeTools` is authoritative for advertisement and execution: a tool
    // (including `response`) is exposed only when the caller lists it, so the
    // structured-output tool is included when listed and inert when omitted.
    ...resolveEffectiveTools(opts.tools, opts.activeTools),
  };
  const internalOpts = opts as InternalStreamResponseOpts;
  internalOpts[STREAM_SETTLEMENT] ??= {};
  const settlement = internalOpts[STREAM_SETTLEMENT];
  if (settlement.failure) throw settlement.failure.error;
  assertPrimaryBudget(opts);
  (opts as InternalStreamResponseOpts)[STREAM_RETRY_BUDGET] ??= {
    rateLimit: 0,
    idleResume: 0,
    emptyFinish: 0,
  };
  if (retryBudgetOf(opts).onFallback && opts.fallbackModel !== undefined)
    opts = onFallbackModel(opts);
  const streamSteps: StepResult<ToolSet>[] =
    (opts as InternalStreamResponseOpts)[STREAM_STEPS] ?? [];
  (opts as InternalStreamResponseOpts)[STREAM_STEPS] = streamSteps;
  const priorSteps =
    streamSteps.length > 0
      ? [...streamSteps]
      : [
          ...((opts as InternalStreamResponseOpts)[TRANSPORT_RETRY_STEPS] ??
            []),
        ];
  // Bound recovery recursion (summarize → resume → overflow → …).
  const restartDepth = opts._restartDepth ?? 0;
  if (restartDepth > MAX_RESTART_DEPTH) {
    throw new ContextLengthExhaustedError(
      `Context-length recovery exhausted after ${restartDepth} restart cycles`,
      restartDepth,
    );
  }

  const {
    prompt,
    system,
    model,
    messages,
    stopWhen,
    finalStepTools,
    toolChoice,
    tools,
    onStepFinish: userOnStepFinish,
    languageModelMiddleware,
    usageRecorder,
    abortSignal,
    activeTools,
    silent,
    authConfig,
    onFinish,
    onCacheMetrics,
    enableThinking,
    thinkingEffort,
    openAIReasoningEffort,
    reasoning,
    sessionId,
    sessionPath,
    contextRecorder,
    onContextPrepared,
  } = opts;

  // response.messages accumulates generated steps after prepareStep rewrites
  // provider context. The offset prevents transcript writers from appending
  // older, pre-fit messages again.
  let recorderBase: ModelMessage[] | undefined;
  let responseMessageLength = 0;
  const injectedMessages: { offset: number; messages: ModelMessage[] }[] = [];
  const estimatedOverheadTokens = estimateToolsOverheadTokens(tools) + 1_000;
  let preparedInputEstimateTokens = 0;
  let inputSafetyMarginTokens = 10_000;

  let primaryUsageContext: UsageStepContext | undefined;
  let stepFailure: { error: unknown } | undefined;
  const finishStep = async (
    step: Parameters<NonNullable<typeof userOnStepFinish>>[0],
  ) => {
    const stepUsage = normalizeStepUsage(step);
    if (
      step.finishReason === "other" &&
      step.content.length === 0 &&
      !step.usage.inputTokens &&
      !step.usage.outputTokens &&
      !step.usage.totalTokens
    ) {
      log.warn("Provider finished without content or token usage", {
        sessionId,
        finishReason: step.finishReason,
        ...finishDiagnostics(step, opts.model),
      });
    }
    if (
      preparedInputEstimateTokens > 0 &&
      stepUsage.inputTokens > 0 &&
      step.response?.id !== "summarization" &&
      step.response?.id !== "tool-repair"
    ) {
      // Fixed system and tool overhead is already reserved by the fitter; calibrate only the remaining tokenization gap.
      inputSafetyMarginTokens = Math.max(
        inputSafetyMarginTokens,
        stepUsage.inputTokens - preparedInputEstimateTokens + 10_000,
      );
    }
    // Canonical commit precedes every downstream use; the recorder latches
    // rejections (SDK notify() swallows them) until the next turn gate or
    // agent-side flush turns the latch into a stream failure.
    // Synthetic summarization/tool-repair events re-report context that
    // already includes the base (messagesContainer.current) — committing
    // them would duplicate the prefix.
    if (
      contextRecorder &&
      step.response.id !== "summarization" &&
      step.response.id !== "tool-repair"
    ) {
      if (!recorderBase) {
        throw new Error("context recorder active without a committed base");
      }
      await contextRecorder.checkpoint({
        messages: [
          ...recorderBase,
          ...step.response.messages.slice(responseMessageLength),
        ],
        system: effectiveSystem ?? null,
      });
    }
    if (
      step.response?.id !== "summarization" &&
      step.response?.id !== "tool-repair"
    ) {
      if (
        opts.harness === "general" ||
        opts.getPendingMessages ||
        opts.getFinalResponseMessages ||
        opts.getTurnContinuation
      )
        streamSteps.push(step);
      messagesContainer.completedSteps?.push(step);
      if (step.response?.messages) {
        messagesContainer.completed = [
          ...messagesContainer.current,
          ...step.response.messages.slice(responseMessageLength),
        ];
      }
      if (step.response?.messages)
        responseMessageLength = step.response.messages.length;
    }
    if (
      onCacheMetrics &&
      (stepUsage.cacheReadTokens > 0 || stepUsage.cacheWriteTokens > 0)
    ) {
      await onCacheMetrics({
        cacheReadInputTokens: stepUsage.cacheReadTokens,
        cacheCreationInputTokens: stepUsage.cacheWriteTokens,
      });
    }
    // Preserve the SDK step's prototype getters (text, toolCalls, etc.).
    await userOnStepFinish?.(Object.assign(step, { contextWindow }));
  };
  const pendingStepWrites = new Set<Promise<void>>();
  const onStepFinish: typeof userOnStepFinish = async (step) => {
    const write = finishStep(step).catch((error: unknown) => {
      // SDK notify() swallows callback failures; a host must never accept uncommitted work.
      if (opts.getTurnContinuation) settlement.failure ??= { error };
      if (step.response?.id !== "tool-repair" || opts.getTurnContinuation)
        stepFailure ??= { error };
      throw error;
    });
    pendingStepWrites.add(write);
    try {
      await write;
    } finally {
      pendingStepWrites.delete(write);
    }
  };
  const reusableModel =
    nativeRecovery?.modelId === model ? nativeRecovery.model : undefined;
  const providerModel =
    reusableModel ??
    (() => {
      const baseProviderModel = withSummaryResponseIds(
        withNativeRolloutEvidenceModel(
          withModelCallDiagnostics(getProviderModel(model, authConfig)),
          {
            requestedModelId: model,
            operationKind: "agent.stream",
            sessionId,
          },
        ),
      );
      return languageModelMiddleware
        ? wrapLanguageModel({
            model: baseProviderModel,
            middleware: languageModelMiddleware,
          })
        : baseProviderModel;
    })();
  // Undefined when the model has no cache breakpoint we can express (non-Claude
  // Bedrock models, OpenAI/Google/OpenRouter) — those run uncached.
  const cacheBreakpoint = cacheBreakpointFor(model);

  // Models that mis-parse multiple tool calls per turn (DeepSeek V3.1 on
  // Bedrock) are constrained to one tool call per turn via system prompt —
  // single calls parse correctly, parallel calls drop/empty arguments. Only
  // applied when tools are actually bound. See prefersSequentialToolCalls.
  // Computed before context fitting so token budgeting accounts for the
  // appended instruction that is actually sent to the provider.
  const systemWithToolPolicy = applySequentialToolCallPolicy(
    system,
    tools,
    model,
  );
  if (systemWithToolPolicy !== undefined)
    opts.onSystemPromptPrepared?.(systemWithToolPolicy);

  const contextWindow = getContextWindow(
    model,
    authConfig?.customProviders,
    authConfig?.hoonifyModels,
    authConfig?.ollama,
  );
  const maxOutputTokens = streamOutputTokenLimit(opts);
  const outputCeiling = getMaxOutputTokens(
    model,
    authConfig?.customProviders,
    authConfig?.hoonifyModels,
    authConfig?.ollama,
  );
  // History is budgeted against `maxOutputTokens`; each call may use the room
  // its actual input leaves, less the thinking budget providers add on top.
  const outputRoom = (inputTokens: number, system?: string) =>
    Math.min(
      outputCeiling,
      Math.max(
        maxOutputTokens,
        contextWindow -
          Math.min(10_000, Math.floor(maxOutputTokens / 2)) -
          estimatedOverheadTokens -
          inputSafetyMarginTokens -
          (system ? estimateTokens(system) : 0) -
          inputTokens,
      ),
    );
  const resultMaxBytes = toolResultMaxBytes({
    contextWindow,
    maxOutputTokens,
    overheadTokens: estimatedOverheadTokens,
    system: systemWithToolPolicy,
  });
  const preparedMessages =
    messages &&
    prepareToolResults(messages, {
      maxBytes: resultMaxBytes,
      sessionPath: opts.sessionPath,
      cleared: compactionState.clearedToolResults,
    });
  if (
    preparedMessages &&
    (!opts.primaryModelOnly || opts.runContextCompaction) &&
    !opts._proactiveSummaryFailures &&
    shouldSummarizeBeforeFitting(
      preparedMessages,
      contextWindow,
      maxOutputTokens,
      estimatedOverheadTokens,
      inputSafetyMarginTokens,
      systemWithToolPolicy,
      toolChoice,
    )
  ) {
    return wrapStreamWithErrorHandler(
      createSummarizationStream(
        preparedMessages,
        {
          ...opts,
          _compactionTrigger: "proactive",
          _proactiveSummaryMayFit: true,
        },
        providerModel,
      ),
      { current: preparedMessages },
      opts,
      providerModel,
      silent,
      true,
    );
  }

  // Proactive context fit: compact before the call. Reactive recovery
  // below is a safety net for tokenizer drift the estimate doesn't catch.
  let fittedMessages = preparedMessages;
  let proactiveFitFailed = false;
  let stepOutputTokens = outputRoom(
    estimateTokens(prompt ?? ""),
    systemWithToolPolicy,
  );
  if (messages && messages.length > 0) {
    // Fit raw history so cleared results save their original output.
    const fitted = fitMessagesToContext(messages, {
      contextWindow,
      maxOutputTokens,
      system: systemWithToolPolicy,
      tools,
      sessionPath: opts.sessionPath,
      clearedToolResults: compactionState.clearedToolResults,
      onCleared: opts.onResultsCleared,
      resultMaxBytes,
      telemetry: {
        trigger: "proactive",
        model,
        sessionId,
        restartDepth,
        previous: opts._compaction?.last,
      },
    });
    if (fitted.compaction) compactionState.last = fitted.compaction;
    fittedMessages = fitted.messages;
    proactiveFitFailed = !fitted.fitsBudget;
    stepOutputTokens = outputRoom(
      fitted.estimatedInputTokens,
      systemWithToolPolicy,
    );
    if (fitted.modified && !silent) {
      log.warn(
        `Proactive context fit: compacted messages to ~${fitted.estimatedInputTokens} tokens (fits=${fitted.fitsBudget})`,
      );
    }
  }

  // Container reference is stable; value gets reassigned by `prepareStep`
  // and the recovery paths so nested retries read the latest compacted view.
  const messagesContainer: {
    current: ModelMessage[];
    completed?: ModelMessage[];
    completedSteps?: StepResult<ToolSet>[];
  } = { current: fittedMessages || [], completedSteps: [] };

  // Clearing old results alone can't fit — escalate before sending a doomed request.
  // Wrap with the same error handler the streamText path uses, otherwise
  // an overflow inside the summarization call itself escapes uncaught while
  // the equivalent post-streamText path (line ~880) recovers.
  if (proactiveFitFailed && fittedMessages) {
    if (opts.primaryModelOnly && !opts.runContextCompaction)
      throw new Error(
        "Context compaction is disabled in primary-model-only mode",
      );
    if (!silent) {
      log.warn(
        `Proactive context fit returned fitsBudget=false on ${fittedMessages.length} messages — escalating to summarization before send`,
      );
    }
    // Pass `opts` through unchanged. The slot for this escalation is
    // consumed by `summarizeConversation`'s internal `_restartDepth + 1`
    // bump on the resumed `streamResponse` call — pre-bumping here would
    // double-count vs the reactive Layer 3 path (which also passes
    // `opts._restartDepth` to `createSummarizationStream` after a
    // no-retry fall-through). With the post-bump, all three escalation
    // entry points (proactive, outer-catch, reactive Layer 3) consume
    // exactly one depth slot per summarization attempt — symmetric.
    return wrapStreamWithErrorHandler(
      createSummarizationStream(
        fittedMessages,
        {
          ...opts,
          _compactionTrigger: "proactive",
          _proactiveSummaryMayFit: false,
        },
        providerModel,
      ),
      messagesContainer,
      opts,
      providerModel,
      silent,
      true,
    );
  }

  // For cacheable models, move the system prompt into messages behind a cache
  // breakpoint. This caches tools + system prompt across multi-turn
  // conversations (~90% cost reduction on cache hits).
  let effectiveSystem: string | undefined = systemWithToolPolicy;
  let effectiveMessages: ModelMessage[] | undefined = fittedMessages;

  if (cacheBreakpoint && systemWithToolPolicy) {
    const baseMessages: ModelMessage[] = fittedMessages ?? [
      { role: "user" as const, content: prompt },
    ];
    effectiveMessages = withCachedSystemPrompt(
      systemWithToolPolicy,
      baseMessages,
      cacheBreakpoint,
    );
    effectiveSystem = undefined;
  }

  // Build providerOptions for extended thinking when enabled on a supported model.
  // Caching uses message-level breakpoints (withCachedSystemPrompt / withCachedLastMessage),
  // not top-level providerOptions, so there is no collision.
  // Note: when thinking is enabled, temperature must not be set (Anthropic rejects it);
  // this path never sets temperature, so there is nothing to clear.
  const reasoningProviderOptions = buildReasoningProviderOptions(model, {
    enableThinking,
    thinkingEffort,
    openAIReasoningEffort,
    reasoning,
    customProviders: authConfig?.customProviders,
    maxOutputTokens,
  });
  const openRouterProviderOptions = buildOpenRouterProviderOptions(model);
  const providerOptions = mergeProviderOptions(
    reasoningProviderOptions,
    openRouterProviderOptions,
  );

  const repairCapabilities = getReasoningCapabilities(
    model,
    authConfig?.customProviders,
  );
  const disableRepairThinking =
    repairCapabilities.transport === "bedrock" &&
    !!repairCapabilities.thinking &&
    repairCapabilities.canDisable;
  const repairReasoningOptions = disableRepairThinking
    ? buildModelReasoningOptions(model, "disabled", {
        customProviders: authConfig?.customProviders,
        maxOutputTokens,
      })
    : reasoningProviderOptions;
  const repairProviderOptions = mergeProviderOptions(
    repairReasoningOptions,
    openRouterProviderOptions,
  );

  let rateLimitRetryCount = 0;

  // Make `activeTools` authoritative: advertise, execute, and enumerate only
  // the allowlisted tools. A no-op when `activeTools` is empty/undefined.
  // `resolveEffectiveTools` above already filtered the map and cleared
  // `activeTools`, so this is a no-op on the normal path; kept for callers that
  // reach streamText with an intact `activeTools` (identity when undefined).
  const allowedTools = withResponseToolActive(tools, activeTools);
  const effectiveTools = restrictToolsToActive(tools, allowedTools);

  try {
    // Create the appropriate provider instance. The span tracker captures
    // the SDK's root generation span for error marking (see below).
    const generationSpans = createGenerationSpanTracker();
    const attemptAbort = new AbortController();
    const attemptSignal = abortSignal
      ? AbortSignal.any([abortSignal, attemptAbort.signal])
      : attemptAbort.signal;
    const repairAbort = new AbortController();
    const repairSignal = AbortSignal.any([attemptSignal, repairAbort.signal]);
    let cancelModelStream: ((reason: unknown) => Promise<void>) | undefined;
    const upstream: UpstreamProgress = { providerFinished: false };
    const abortAttemptWork = (reason: unknown) => {
      // Aborting the SDK here can make it return a previous completed step instead of the receipt error.
      if (settlement.failure) repairAbort.abort(reason);
      else attemptAbort.abort(reason);
    };
    const repairs = new Set<Promise<unknown>>();
    let repairDrainFailure: unknown;
    const isDrainFailure = (error: unknown): boolean => {
      for (let cause = error, depth = 0; cause != null && depth < 6; depth++) {
        const name = (cause as { name?: unknown }).name;
        if (
          name === "ModelStreamDrainError" ||
          name === "ModelStreamDrainTimeoutError"
        )
          return true;
        cause = (cause as { cause?: unknown }).cause;
      }
      return false;
    };
    // Cancelling the SDK fullStream only detaches its subscriber.
    const attemptModel = wrapLanguageModel({
      model: providerModel,
      middleware: {
        specificationVersion: "v3",
        transformParams: async ({ type, params }) =>
          type === "stream"
            ? { ...params, maxOutputTokens: stepOutputTokens }
            : params,
        wrapStream: async ({ doStream }) => {
          assertPrimaryBudget(opts);
          upstream.providerFinished = false;
          primaryUsageContext = undefined;
          // Per provider attempt, so a retried step is dated by the attempt that produced its usage.
          const startedAt = new Date();
          const pending = doStream();
          let reader:
            | ReadableStreamDefaultReader<LanguageModelV3StreamPart>
            | undefined;
          let sourceSettled = false;
          let cancellation: Promise<void> | undefined;
          const cancelSource = (reason: unknown): Promise<void> => {
            if (cancellation) return cancellation;
            if (sourceSettled) return Promise.resolve();
            const cancel = async () => {
              // Request cancellation before abort listeners can close the source.
              const acquiredReader = reader;
              if (acquiredReader) return acquiredReader.cancel(reason);
              let source: Awaited<typeof pending>;
              try {
                source = await pending;
              } catch {
                // Rejected acquisition has no source left to cancel.
                return;
              }
              return reader
                ? reader.cancel(reason)
                : source.stream.cancel(reason);
            };
            cancellation = cancel().catch((cause: unknown) => {
              throw new ModelStreamDrainError(cause);
            });
            return cancellation;
          };
          cancelModelStream = cancelSource;
          const source = await pending;
          reader = source.stream.getReader();
          // An errored stream's cancel rejects its stored error without cancelling again.
          void reader.closed.then(
            () => {
              sourceSettled = true;
            },
            () => {
              sourceSettled = true;
            },
          );
          const ownedReader = reader;
          const deferredParts: LanguageModelV3StreamPart[] = [];
          let hasContent = false;
          const usageSink = resolveUsageSink(usageRecorder);
          return {
            ...source,
            stream: new ReadableStream({
              async pull(controller) {
                try {
                  for (;;) {
                    const next = await ownedReader.read();
                    if (next.done) {
                      if (deferredParts.length)
                        throw new Error(
                          "Model stream ended before reporting tool-call usage",
                        );
                      controller.close();
                      return;
                    }
                    const part = next.value;
                    upstream.resetIdleTimer?.();
                    if (part.type === "finish") {
                      const usage = normalizeProviderUsage(part);
                      const errorFinish = part.finishReason.unified === "error";
                      const hasUsage =
                        usage.inputTokens > 0 ||
                        usage.outputTokens > 0 ||
                        usage.cacheReadTokens > 0 ||
                        usage.cacheWriteTokens > 0;
                      const retryBudget = (opts as InternalStreamResponseOpts)[
                        STREAM_RETRY_BUDGET
                      ];
                      if (
                        part.finishReason.unified === "other" &&
                        !hasContent &&
                        !hasUsage &&
                        !opts.primaryModelOnly &&
                        (retryBudget?.emptyFinish ?? 0) <
                          MAX_EMPTY_FINISH_RETRIES
                      ) {
                        const inputTokens =
                          part.usage.inputTokens.total ?? null;
                        const outputTokens =
                          part.usage.outputTokens.total ?? null;
                        const diagnostics = {
                          model,
                          rawFinishReason: part.finishReason.raw ?? null,
                          inputTokens,
                          outputTokens,
                          totalTokens:
                            inputTokens !== null && outputTokens !== null
                              ? inputTokens + outputTokens
                              : null,
                        };
                        log.warn(
                          "Provider finished without content or token usage",
                          {
                            sessionId,
                            finishReason: "other",
                            ...diagnostics,
                          },
                        );
                        throw new EmptyProviderFinishError(diagnostics);
                      }
                      upstream.providerFinished = !errorFinish || hasUsage;
                      try {
                        if (upstream.providerFinished) {
                          const receipt = emitUsage(model, usage, usageSink, {
                            startedAt,
                            includeEmpty:
                              !!(
                                usageRecorder ??
                                stepContextStore.getStore()?.usageSink
                              ) || errorFinish,
                          });
                          upstream.receipt = receipt;
                          upstream.resetIdleTimer?.();
                          primaryUsageContext = await receipt;
                        }
                      } catch (error) {
                        settlement.failure ??= { error };
                        stepFailure ??= { error };
                        await drainIdleStream(error).catch(() => {
                          // Cleanup must not replace the receipt rejection.
                        });
                        throw error;
                      } finally {
                        upstream.receipt = undefined;
                        upstream.resetIdleTimer?.();
                      }
                      attemptSignal.throwIfAborted();
                      for (const deferred of deferredParts)
                        controller.enqueue(deferred);
                      deferredParts.length = 0;
                      controller.enqueue(part);
                      return;
                    }
                    if (part.type === "error") {
                      deferredParts.length = 0;
                      controller.enqueue(part);
                      continue;
                    }
                    if (
                      (part.type === "text-delta" && part.delta.length > 0) ||
                      (part.type === "reasoning-delta" &&
                        part.delta.length > 0) ||
                      part.type === "tool-call" ||
                      part.type === "tool-result" ||
                      part.type === "file" ||
                      part.type === "source"
                    ) {
                      hasContent = true;
                    }
                    if (
                      usageSink &&
                      (deferredParts.length > 0 || part.type === "tool-call")
                    ) {
                      deferredParts.push(part);
                      continue;
                    }
                    controller.enqueue(part);
                    return;
                  }
                } catch (error) {
                  if (stepFailure || !isStreamTransportError(error)) {
                    stepFailure ??= { error };
                    throw error;
                  }
                  // Let the SDK finalize tool results before recovery reads its transcript.
                  controller.enqueue({ type: "error", error });
                  controller.close();
                }
              },
              cancel: cancelSource,
            }),
          };
        },
      },
    });
    let attemptDrain: Promise<void> | undefined;
    const drainIdleStream = (reason: unknown): Promise<void> => {
      if (attemptDrain) return attemptDrain;
      const firstReason = attemptSignal.aborted ? attemptSignal.reason : reason;
      const cancellation = cancelModelStream?.(firstReason);
      const pendingRepairs = [...repairs];
      const receipt = upstream.receipt;
      abortAttemptWork(firstReason);
      attemptDrain = (async () => {
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
          await Promise.race([
            Promise.allSettled([
              cancellation,
              Promise.allSettled(pendingStepWrites),
              receipt,
              ...pendingRepairs.map((repair) =>
                repair.catch((error: unknown) => {
                  if (isDrainFailure(error)) throw error;
                }),
              ),
            ]).then((results) => {
              for (const result of results) {
                if (result.status === "rejected") throw result.reason;
              }
            }),
            new Promise<never>((_, reject) => {
              timer = setTimeout(
                () =>
                  reject(
                    Object.assign(
                      new Error(
                        "Stalled model stream did not drain within 30 seconds",
                      ),
                      { name: "ModelStreamDrainTimeoutError" },
                    ),
                  ),
                30_000,
              );
            }),
          ]);
          if (repairDrainFailure !== undefined) throw repairDrainFailure;
        } finally {
          clearTimeout(timer);
        }
      })();
      return attemptDrain;
    };
    const settleAttempt = async () => {
      const { failure } = settlement;
      if (
        failure ||
        attemptSignal.aborted ||
        repairs.size > 0 ||
        upstream.receipt ||
        pendingStepWrites.size > 0
      ) {
        await drainIdleStream(
          failure
            ? failure.error
            : attemptSignal.aborted
              ? attemptSignal.reason
              : new DOMException(
                  "Model stream consumption ended",
                  "AbortError",
                ),
        );
      }
      if (repairDrainFailure !== undefined) throw repairDrainFailure;
    };
    let attemptFailed = false;
    const responseOptions: Parameters<typeof streamText>[0] = {
      model: attemptModel,
      system: effectiveSystem,
      ...(effectiveMessages ? { messages: effectiveMessages } : { prompt }),
      allowSystemInMessages: true,
      stopWhen: [
        ...spanningPriorSteps(stopWhen, priorSteps),
        () => attemptFailed || !!stepFailure || primaryBudgetExhausted(opts),
      ],
      toolChoice,
      tools: effectiveTools,
      maxRetries: 3,
      providerOptions,
      // Step history would retain a serialized request body per step, and
      // later steps re-send the whole conversation, so they accumulate.
      // Native capture reads the provider stream result, not this filter.
      experimental_include: { requestBody: false },
      // The forwarding tracer keeps a handle on the SDK's root generation
      // span: error-part runs complete normally in the SDK, so nothing
      // marks the span failed — the wrapper's catch does.
      experimental_telemetry: {
        ...createAiTelemetrySettings({
          operation: "apex.agent.stream",
          sessionId,
          compaction: opts._compaction?.last,
          reasoning: {
            requested: reasoning ?? "legacy-default",
            parameters: JSON.stringify(reasoningProviderOptions ?? {}),
          },
        }),
        tracer: generationSpans.tracer,
      },
      // Pin actual emission to the same value `fitMessagesToContext`
      // reserved for output. Without this, the SDK applies provider
      // defaults that can exceed our budget — e.g. GPT-4o defaults to
      // 16K output but our messages were sized assuming a smaller
      // reservation. Making the value explicit closes that drift class.
      maxOutputTokens,
      // Awaiting inside prepareStep keeps streamResponse synchronous; the
      // SDK awaits it before provider dispatch, so every turn and every
      // recovery re-entry commits before use.
      prepareStep: async (step) => {
        assertPrimaryBudget(opts);
        let stepMessages = projectFailedToolCalls(
          step.messages,
          [...priorSteps, ...step.steps].flatMap(
            (previous) => previous.toolCalls,
          ),
        );
        const finalStep =
          !!finalStepTools?.length &&
          ((opts.remainingPrimarySteps !== undefined &&
            opts.remainingPrimarySteps() <= 1) ||
            (await isFinalStep(
              stopWhen,
              priorSteps,
              step.steps,
              !!opts.getTurnContinuation,
            )));
        if (opts.getPendingMessages) {
          const notifications = await opts.getPendingMessages(false, finalStep);
          if (notifications.length)
            injectedMessages.push({
              offset: stepMessages.length,
              messages: notifications,
            });
          // The SDK rebuilds raw history each step; preserve each notification's original position.
          for (const injection of [...injectedMessages].reverse()) {
            stepMessages = [
              ...stepMessages.slice(0, injection.offset),
              ...injection.messages,
              ...stepMessages.slice(injection.offset),
            ];
          }
        }
        if (step.stepNumber > 0) {
          const preparedStep = prepareToolResults(stepMessages, {
            maxBytes: resultMaxBytes,
            sessionPath,
            cleared: compactionState.clearedToolResults,
          });
          if (
            (!opts.primaryModelOnly || opts.runContextCompaction) &&
            (opts._proactiveSummaryFailures ?? 0) <
              MAX_PROACTIVE_SUMMARY_FAILURES &&
            shouldSummarizeBeforeFitting(
              preparedStep,
              contextWindow,
              maxOutputTokens,
              estimatedOverheadTokens,
              inputSafetyMarginTokens,
              effectiveSystem,
              toolChoice,
            )
          ) {
            messagesContainer.current = preparedStep;
            throw new InStreamCompactionRequired({
              messages: preparedStep,
              estimatedInputTokens: estimateMessageTokens(preparedStep),
              modified: false,
              fitsBudget: true,
            });
          }
          const fitted = fitMessagesToContext(stepMessages, {
            contextWindow,
            maxOutputTokens,
            system: effectiveSystem,
            tools,
            overheadTokens: estimatedOverheadTokens,
            sessionPath,
            clearedToolResults: compactionState.clearedToolResults,
            onCleared: opts.onResultsCleared,
            resultMaxBytes,
            safetyMarginTokens: inputSafetyMarginTokens,
            telemetry: {
              trigger: "proactive",
              model,
              sessionId,
              restartDepth,
              previous: compactionState.last,
            },
          });
          if (fitted.compaction) compactionState.last = fitted.compaction;
          stepMessages = fitted.messages;
          stepOutputTokens = outputRoom(
            fitted.estimatedInputTokens,
            effectiveSystem,
          );
          if (!fitted.fitsBudget) {
            messagesContainer.current = stepMessages;
            throw new InStreamCompactionRequired(fitted);
          }
        }
        // Strip trailing empty assistant turns before checkpointing and
        // dispatch so prefill-forbidding models (e.g. Claude 4.6+) and
        // recorded transcripts never see a blank tail.
        stepMessages = stripTrailingEmptyAssistantMessages(stepMessages);
        if (contextRecorder) {
          recorderBase = structuredClone(stepMessages);
          // Full logical context each turn — accepted step outputs must
          // survive into every later commit, and system is explicit (when
          // cached into messages, effectiveSystem is undefined → null).
          await contextRecorder.checkpoint({
            messages: stepMessages,
            system: effectiveSystem ?? null,
          });
        }
        // Update the container with the latest messages
        messagesContainer.current = stepMessages;
        preparedInputEstimateTokens =
          estimateMessageTokens(stepMessages) +
          estimatedOverheadTokens +
          (effectiveSystem ? estimateTokens(effectiveSystem) : 0);
        onContextPrepared?.({
          messages: stepMessages,
          responseMessageOffset: responseMessageLength,
        });
        // Mark the last message so the growing conversation caches incrementally
        const finalTools = finalStep
          ? // A forced toolChoice is rejected alongside Anthropic extended thinking.
            { activeTools: finalStepTools }
          : undefined;
        if (cacheBreakpoint) {
          return {
            messages: withCachedLastMessage(stepMessages, cacheBreakpoint),
            ...finalTools,
          };
        }
        return stepMessages === step.messages && !finalTools
          ? undefined
          : { messages: stepMessages, ...finalTools };
      },
      onError: async ({ error }: { error: unknown }) => {
        attemptFailed = true;
        if (opts.primaryModelOnly) return;
        // Never throw here: the SDK calls this inside its stream pipeline,
        // and a thrown callback kills the pipeline's terminal lifecycle —
        // the root generation span never ends and nothing exports. Return
        // normally instead; the error part continues downstream and the
        // consumption wrapper converts it to a thrown error (after the
        // tail drains), where the retry machinery takes over.
        const errorMessage =
          error instanceof Error ? error.message : String(error);
        if (
          errorMessage.toLowerCase().includes("too many tokens") ||
          errorMessage.toLowerCase().includes("overloaded")
        ) {
          rateLimitRetryCount++;
          if (getInferenceRecorder(opts)) {
            // This SDK callback must not throw, including when cancellation ends its wait.
            await delay(1000 * rateLimitRetryCount, undefined, {
              signal: abortSignal,
            }).catch(() => {});
          } else {
            await new Promise((resolve) =>
              setTimeout(resolve, 1000 * rateLimitRetryCount),
            );
          }
        }
      },
      onStepFinish,
      abortSignal: attemptSignal,
      activeTools: allowedTools,
      experimental_repairToolCall: (options) => {
        attemptSignal.throwIfAborted();
        const repair = Promise.resolve().then(async () => {
          attemptSignal.throwIfAborted();
          const { toolCall, inputSchema, tools, error } = options;
          opts.onInvalidToolCall?.(toolCall.toolName);
          const responseInputSchema =
            toolCall.toolName === RESPONSE_TOOL_NAME
              ? tools[RESPONSE_TOOL_NAME]?.inputSchema
              : undefined;
          if (responseInputSchema) {
            const unwrapped = await unwrapStringifiedResponseResult(
              toolCall.input,
              responseInputSchema,
            );
            if (unwrapped) return { ...toolCall, input: unwrapped };
          }
          if (opts.primaryModelOnly) return null;
          // [response-debug] Log when repair fires for `response` (streamed args failed Zod validation), bypassing `silent`.
          if (RESPONSE_DEBUG && toolCall.toolName === RESPONSE_TOOL_NAME) {
            const raw = toolCall.input;
            const rawLen =
              typeof raw === "string" ? raw.length : JSON.stringify(raw).length;
            log.warn(
              `[response-debug] experimental_repairToolCall FIRED for response ` +
                `rawInputChars=${rawLen} error=${(error.message || String(error)).slice(0, 200)}`,
            );
          }

          // Fail closed for security-sensitive tools: never let repair invent or
          // replace arguments (e.g. a spawn `target`). Returning null drops the
          // invalid call instead of executing a model-synthesized one.
          if (isRepairFailClosedTool(toolCall.toolName)) {
            if (!silent) {
              log.warn(
                `Tool-call repair disabled for security-sensitive tool "${toolCall.toolName}" — failing closed (no argument synthesis).`,
              );
            }
            return null;
          }

          try {
            if (!silent) {
              log.debug(`Repairing tool call: ${toolCall.toolName}`, {
                error: error.message || String(error),
              });

              // Log specific details for common enum errors
              if (
                error.message &&
                (error.message.includes("severity") ||
                  error.message.includes("riskLevel"))
              ) {
                log.debug(
                  "Enum validation error — tool call repair will normalize the value",
                );
              }
            }

            // Get the actual tool definition which contains the Zod schema
            const tool = tools[toolCall.toolName];
            if (!tool?.inputSchema) {
              if (!silent) {
                log.warn(
                  `Cannot repair tool call: ${toolCall.toolName} not found or has no schema`,
                );
              }
              return null;
            }

            const jsonSchema = await inputSchema({
              toolName: toolCall.toolName,
            });

            // Bound input + schema so the repair call can't itself overflow.
            const rawInput = toolCall.input;
            const inputAsText =
              typeof rawInput === "string"
                ? rawInput
                : JSON.stringify(rawInput);
            const boundedInput = truncateWithMarker(
              inputAsText,
              MAX_TOOL_INPUT_CHARS,
            );
            const boundedSchema = truncateWithMarker(
              JSON.stringify(jsonSchema),
              MAX_SCHEMA_CHARS,
              "schema",
            );

            // Repair fires only on some replays, so it shares the enclosing step's stepSeq.
            const repairStep = primaryUsageContext;
            const repairAttempts = trackAttemptStart(providerModel);
            const { output: repairedArgs } = await withCallUsage(
              (onRepairStepFinish) =>
                runWithNativeRolloutOperation(
                  { operationKind: "tool.repair", sessionId },
                  () =>
                    generateText({
                      onStepFinish: onRepairStepFinish,
                      model: repairAttempts.model,
                      maxOutputTokens: stepOutputTokens,
                      providerOptions: {
                        ...repairProviderOptions,
                        // Durable runtime: tool-call repair fires only when a
                        // replayed tool call fails validation — nondeterministically
                        // vs the first run — so it must stay off the checkpoint
                        // journal. The agent-runtime middleware reads this namespace
                        // and runs the call without a durable step; the underlying
                        // provider ignores it.
                        pensarRuntime: { ephemeral: true },
                      },
                      output: Output.object({
                        schema: tool.inputSchema, // Use the actual Zod schema from the tool
                      }),
                      prompt: [
                        `The model tried to call the tool "${toolCall.toolName}"` +
                          ` with the following inputs:`,
                        boundedInput,
                        `The tool accepts the following schema:`,
                        boundedSchema,
                        `Error encountered: ${error}`,
                        "Please fix the inputs to match the schema.",
                        "",
                        "IMPORTANT: For enum fields like 'severity' or 'riskLevel', use ONLY the exact values from the enum (e.g., 'HIGH', 'CRITICAL', 'MEDIUM', 'LOW').",
                        "Do not add prefixes, suffixes, or formatting characters like '>', '-', '!', etc.",
                      ].join("\n"),
                      abortSignal: repairSignal,
                      experimental_telemetry: createAiTelemetrySettings({
                        operation: "apex.tool.repair",
                        sessionId,
                        reasoning: {
                          requested: disableRepairThinking
                            ? "disabled"
                            : (reasoning ?? "legacy-default"),
                          parameters: JSON.stringify(
                            repairReasoningOptions ?? {},
                          ),
                        },
                      }),
                    }),
                ),
              // Awaited: the callback persists messages and records usage — a
              // detached invocation would leak unhandled rejections into the
              // tool loop. Provider metadata and cache details flow through so
              // repair usage stays attributable.
              async ({
                usage: repairUsage,
                providerMetadata: repairProviderMetadata,
                response,
              }) => {
                const startedAt = repairAttempts.startedAt();
                const repairResponseId = response?.id || newAttemptId();
                try {
                  await reportStreamCallInStep(opts, {
                    usage: repairUsage,
                    providerMetadata: repairProviderMetadata,
                    startedAt,
                    slot: claimCallInStep(`repair:${toolCall.toolCallId}`, {
                      id: repairResponseId,
                      kind: "repair",
                      step: repairStep,
                      usageKey: `repair:${JSON.stringify([toolCall.toolCallId, repairResponseId])}`,
                    }),
                  });
                } catch (error) {
                  stepFailure ??= { error };
                  throw error;
                }
                try {
                  // An abandoned attempt's repair was still billed: record its
                  // usage, but none of the step's late effects.
                  if (!repairSignal.aborted) {
                    await onStepFinish({
                      text: "",
                      reasoning: undefined,
                      reasoningDetails: [],
                      files: [],
                      sources: [],
                      toolCalls: [],
                      toolResults: [],
                      finishReason: "stop",
                      usage: {
                        inputTokens: repairUsage.inputTokens ?? 0,
                        outputTokens: repairUsage.outputTokens ?? 0,
                        totalTokens: repairUsage.totalTokens ?? 0,
                        ...(repairUsage.inputTokenDetails
                          ? { inputTokenDetails: repairUsage.inputTokenDetails }
                          : {}),
                      },
                      warnings: [],
                      request: {},
                      response: {
                        id: "tool-repair",
                        timestamp: startedAt,
                        modelId: "",
                        messages: messagesContainer.current,
                      },
                      providerMetadata: repairProviderMetadata,
                      stepType: "initial",
                      isContinued: false,
                    } as unknown as Parameters<
                      StreamTextOnStepFinishCallback<ToolSet>
                    >[0]);
                  }
                } catch (callbackError) {
                  if (stepFailure) throw stepFailure.error;
                  if (isDrainFailure(callbackError)) throw callbackError;
                  if (!silent) {
                    log.warn("Error reporting tool repair usage", {
                      error: String(callbackError),
                    });
                  }
                }
              },
            );

            if (stepFailure) throw stepFailure.error;
            repairSignal.throwIfAborted();
            if (repairedArgs === undefined || repairedArgs === null) {
              if (!silent) {
                log.warn(
                  `Tool call repair for "${toolCall.toolName}" produced no valid output`,
                );
              }
              return null;
            }
            return { ...toolCall, input: JSON.stringify(repairedArgs) };
          } catch (repairError) {
            if (stepFailure) throw stepFailure.error;
            if (isDrainFailure(repairError)) throw repairError;
            repairSignal.throwIfAborted();
            if (!silent) {
              log.warn("Error repairing tool call", {
                error: String(repairError),
              });
            }
            return null;
          }
        });
        repairs.add(repair);
        void repair.then(
          () => {
            repairs.delete(repair);
          },
          (error: unknown) => {
            if (isDrainFailure(error)) {
              repairDrainFailure = error;
              abortAttemptWork(error);
            }
            repairs.delete(repair);
          },
        );
        return repair;
      },
      onFinish,
    };
    let recovery =
      nativeRecovery &&
      (reusableModel
        ? nativeRecovery
        : { ...nativeRecovery, modelId: model, model: providerModel });
    const response = recovery
      ? streamText(responseOptions)
      : runWithNativeRolloutOperation(
          { operationKind: "agent.stream", sessionId },
          () => {
            const operation = new AsyncResource("apex.native-stream-recovery");
            recovery = {
              modelId: model,
              model: providerModel,
              run: (fn) => operation.runInAsyncScope(fn),
            };
            return streamText(responseOptions);
          },
        );

    // Wrap the stream to catch async errors during consumption
    const recoveryOpts: InternalStreamResponseOpts = recovery
      ? { ...opts, [NATIVE_STREAM_RECOVERY]: recovery }
      : opts;
    return wrapStreamWithErrorHandler(
      response,
      messagesContainer,
      recoveryOpts,
      providerModel,
      silent,
      false,
      generationSpans,
      drainIdleStream,
      settleAttempt,
      async () => {
        if (stepFailure) throw stepFailure.error;
        if (opts.getTurnContinuation) {
          await contextRecorder?.flush();
          await getInferenceRecorder(opts)?.flush();
        }
      },
      upstream,
    );
  } catch (error) {
    // Check if the error is related to context length
    const isContextLengthError = checkIfContextLengthError(error);
    if (
      opts.primaryModelOnly &&
      (!opts.runContextCompaction || !isContextLengthError)
    )
      throw error;
    const outerErrorMessage =
      error instanceof Error ? error.message : String(error);

    if (isContextLengthError) {
      if (!silent) {
        log.warn(
          `Context length error, summarizing ${messagesContainer.current.length} messages`,
          { error: outerErrorMessage },
        );
      }
      // Wrap so a context error inside the summarization stream itself
      // (or the resumed `streamResponse` it triggers) is caught and routed
      // through the same recovery cascade as the proactive and reactive
      // paths — invariant I4: every context-recovery failure must be caught
      // at the `streamResponse` boundary, never escape raw to the consumer.
      //
      // Pass `opts` through unchanged — the slot is consumed by
      // `summarizeConversation`'s internal `_restartDepth + 1` bump on
      // the resumed call. See the proactive escalation comment above
      // for the symmetry rationale.
      return wrapStreamWithErrorHandler(
        createSummarizationStream(
          messagesContainer.current,
          { ...opts, _compactionTrigger: "context_overflow" },
          providerModel,
        ),
        messagesContainer,
        opts,
        providerModel,
        silent,
        true,
      );
    }
    if (!silent) {
      log.error("Non-context length error, re-throwing", {
        error: outerErrorMessage,
      });
    }

    // Re-throw if it's not a context length error
    throw error;
  }
}

export interface GenerateObjectOpts<T extends z.ZodType> {
  model: AIModel;
  schema: T;
  prompt: string;
  system?: string;
  maxTokens?: number;
  temperature?: number;
  openAIReasoningEffort?: OpenAIReasoningEffort | null;
  reasoning?: ReasoningSetting;
  authConfig?: AIAuthConfig;
  abortSignal?: AbortSignal;
  onTokenUsage?: (inputTokens: number, outputTokens: number) => void;
  /** Provider middleware applied only to this call's model. */
  languageModelMiddleware?: LanguageModelMiddleware | LanguageModelMiddleware[];
  /** Explicit undefined clears an inherited recorder for an unrecorded child. */
  inferenceRecorder?: InferenceRecorder;
  /** Per-run usage recorder; when set it replaces the global usage callback. */
  usageRecorder?: UsageRecorder;
  /** Session id (`ses_…`) of the caller — stamped onto AI-span telemetry. */
  sessionId?: string;
  /** Stable operation id; defaults to `apex.structured.generate`. */
  operation?: AiTelemetryOperation;
  /** Model this call moves to once `model` is still rate limited or overloaded after two retries. */
  fallbackModel?: AIModel;
}

const MAX_OBJECT_RATE_LIMIT_RETRIES = 8;

export async function generateObjectResponse<T extends z.ZodType>(
  opts: GenerateObjectOpts<T>,
): Promise<z.infer<T>> {
  opts = { ...opts, inferenceRecorder: getInferenceRecorder(opts) };
  return runWithInferenceRecorder(opts.inferenceRecorder, () =>
    generateObjectResponseWithinRecorder(opts),
  );
}

async function generateObjectResponseWithinRecorder<T extends z.ZodType>(
  callOpts: GenerateObjectOpts<T>,
): Promise<z.infer<T>> {
  const {
    schema,
    prompt,
    system,
    maxTokens,
    temperature,
    openAIReasoningEffort,
    authConfig,
    abortSignal,
    onTokenUsage,
    languageModelMiddleware,
    usageRecorder,
    sessionId,
  } = callOpts;
  let opts = callOpts;

  const modelCall = ({ model, reasoning }: GenerateObjectOpts<T>) => {
    const baseProviderModel = withNativeRolloutEvidenceModel(
      withModelCallDiagnostics(getProviderModel(model, authConfig)),
      {
        requestedModelId: model,
        operationKind: nativeRolloutOperation(opts.operation),
        sessionId,
      },
    );
    return {
      model,
      reasoning,
      providerModel: languageModelMiddleware
        ? wrapLanguageModel({
            model: baseProviderModel,
            middleware: languageModelMiddleware,
          })
        : baseProviderModel,
      reasoningProviderOptions: buildReasoningProviderOptions(model, {
        openAIReasoningEffort,
        reasoning,
        customProviders: authConfig?.customProviders,
        maxOutputTokens: maxTokens,
      }),
      openRouterProviderOptions:
        buildOpenRouterStructuredProviderOptions(model),
    };
  };
  let call = modelCall(opts);

  return runWithNativeRolloutOperation(
    {
      operationKind: nativeRolloutOperation(opts.operation),
      sessionId,
    },
    async () => {
      let lastError: unknown;

      for (
        let attempt = 0;
        attempt <= MAX_OBJECT_RATE_LIMIT_RETRIES;
        attempt++
      ) {
        const {
          model,
          reasoning,
          providerModel,
          reasoningProviderOptions,
          openRouterProviderOptions,
        } = call;
        try {
          // maxRetries: 0 makes this call its only provider attempt.
          const startedAt = new Date();
          const { output, usage } = await withCallUsage(
            (onStepFinish) =>
              generateText({
                onStepFinish,
                model: providerModel,
                output: Output.object({
                  schema,
                }),
                prompt,
                system,
                maxOutputTokens: maxTokens,
                temperature,
                providerOptions: mergeProviderOptions(
                  reasoningProviderOptions,
                  openRouterProviderOptions,
                ),
                maxRetries: 0,
                abortSignal,
                experimental_telemetry: createAiTelemetrySettings({
                  operation: opts.operation ?? "apex.structured.generate",
                  sessionId,
                  reasoning: {
                    requested: reasoning ?? "legacy-default",
                    parameters: JSON.stringify(reasoningProviderOptions ?? {}),
                  },
                }),
              }),
            async (call) => {
              await emitUsage(
                model,
                normalizeStepUsage(call),
                resolveUsageSink(usageRecorder),
                { startedAt },
              );
            },
          );

          if (onTokenUsage && usage) {
            onTokenUsage(usage.inputTokens ?? 0, usage.outputTokens ?? 0);
          }

          // zod v4: the AI SDK's `Output.object` no longer carries the schema's
          // inferred type through `output` (it widens to `unknown`), so restore it
          // from the schema generic for callers.
          return output as z.infer<T>;
        } catch (error) {
          // Surface latched persistence/limit failures before any retry
          // classification — they are terminal, never delayed or retried.
          await getInferenceRecorder(opts)?.flush();
          if (
            error instanceof RunPersistenceError ||
            error instanceof RunLimitError ||
            error instanceof RunControlInterruption
          ) {
            throw error;
          }
          lastError = error;

          if (checkIfContextLengthError(error)) {
            const msg = error instanceof Error ? error.message : String(error);
            throw new ContextLengthError(
              `Prompt exceeds model context window: ${msg}`,
            );
          }

          if (
            checkIfRateLimitError(error) &&
            shouldSwitchToFallback(opts, attempt)
          ) {
            await getInferenceRecorder(opts)?.retry({
              authority: "object-rate-limit",
              count: attempt + 1,
              maxRetries: MAX_OBJECT_RATE_LIMIT_RETRIES,
              delayMs: 0,
              fallbackModel: opts.fallbackModel,
            });
            logModelFallback(opts, error);
            opts = withFallbackModel(opts);
            call = modelCall(opts);
            // The fallback gets the full rate-limit budget of its own.
            attempt = -1;
            continue;
          }

          if (
            checkIfRateLimitError(error) &&
            attempt < MAX_OBJECT_RATE_LIMIT_RETRIES
          ) {
            const delayMs = Math.min(1000 * 2 ** attempt, 60_000);
            const recorder = getInferenceRecorder(opts);
            await recorder?.retry({
              authority: "object-rate-limit",
              count: attempt + 1,
              maxRetries: MAX_OBJECT_RATE_LIMIT_RETRIES,
              delayMs,
            });
            await delay(delayMs, undefined, { signal: abortSignal });
            if (abortSignal?.aborted) {
              throw (
                abortSignal.reason ??
                new DOMException("The operation was aborted.", "AbortError")
              );
            }
            continue;
          }

          throw error;
        }
      }

      throw lastError;
    },
  );
}

class ContextLengthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContextLengthError";
  }
}

/**
 * Terminal: all recovery paths exhausted. The only context-length error
 * allowed to escape `streamResponse` — others are recoverable by design.
 */
export class ContextLengthExhaustedError extends Error {
  readonly restartDepth: number;
  constructor(message: string, restartDepth: number) {
    super(message);
    this.name = "ContextLengthExhaustedError";
    this.restartDepth = restartDepth;
  }
}

/** Approved calls cannot be summarized away, so an oversized replay is terminal. */
export class PendingApprovalExceedsContextError extends ContextLengthExhaustedError {
  constructor(restartDepth: number) {
    super(
      "Pending tool approvals do not fit in the model's context window",
      restartDepth,
    );
    this.name = "PendingApprovalExceedsContextError";
  }
}

/** The latest user message is never paraphrased, so one the window cannot hold is terminal. */
export class LatestUserMessageExceedsContextError extends ContextLengthExhaustedError {
  constructor(restartDepth: number) {
    super(
      "The latest user message does not fit in the model's context window",
      restartDepth,
    );
    this.name = "LatestUserMessageExceedsContextError";
  }
}

/** Resume history for a compacted turn: undefined when nothing is replayed. */
export function resumeMessagesWithPinned(
  prompt: string,
  { latestUser, pinned }: { latestUser?: ModelMessage; pinned: ModelMessage[] },
  opts: StreamResponseOpts,
  restartDepth: number,
): ModelMessage[] | undefined {
  const resumePrompt: ModelMessage = { role: "user", content: prompt };
  const replayed = latestUser ? [latestUser, ...pinned] : pinned;
  if (replayed.length === 0) return undefined;
  const messages: ModelMessage[] = [resumePrompt, ...replayed];
  const system = applySequentialToolCallPolicy(
    opts.system,
    opts.tools,
    opts.model,
  );
  const overhead =
    estimateToolsOverheadTokens(opts.tools) +
    1_000 +
    10_000 +
    (system ? estimateTokens(system) : 0);
  const budget =
    getContextWindow(
      opts.model,
      opts.authConfig?.customProviders,
      opts.authConfig?.hoonifyModels,
      opts.authConfig?.ollama,
    ) - streamOutputTokenLimit({ ...opts, messages });
  const fits = (history: ModelMessage[]) =>
    estimateMessageTokens(history) + overhead <= budget;
  if (latestUser && !fits([resumePrompt, latestUser]))
    throw new LatestUserMessageExceedsContextError(restartDepth);
  if (!fits(messages))
    throw new PendingApprovalExceedsContextError(restartDepth);
  return messages;
}

const MAX_RESTART_DEPTH = 3;

const MAX_TOOL_INPUT_CHARS = 8_000;
const MAX_SCHEMA_CHARS = 6_000;

const MINIMAL_RESTART_PROMPT =
  "Continue the previous task. Earlier context was discarded due to repeated context-length errors.";

export {
  applySequentialToolCallPolicy,
  createToolExecutionGate,
  getStreamIdleTimeoutMs,
  SEQUENTIAL_TOOL_CALL_INSTRUCTION,
  StreamIdleTimeoutError,
  withIdleTimeout,
};
