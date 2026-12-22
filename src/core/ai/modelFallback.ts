import type {
  LanguageModelV3,
  LanguageModelV3CallOptions,
  LanguageModelV3Content,
  LanguageModelV3GenerateResult,
  LanguageModelV3Prompt,
  LanguageModelV3StreamPart,
  LanguageModelV3StreamResult,
  SharedV3ProviderOptions,
} from "@ai-sdk/provider";
import { type ModelMessage, wrapLanguageModel } from "ai";
import { convertToLanguageModelPrompt } from "ai/internal";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";
import {
  type AIModel,
  buildOpenRouterProviderOptions,
  buildOpenRouterStructuredProviderOptions,
  buildReasoningProviderOptions,
  mergeProviderOptions,
} from "./ai";
import { cacheBreakpointFor, withCachedLastMessage } from "./caching";
import { classifyModelError, httpErrorStatus } from "./errorStatus";
import { getMaxOutputTokens } from "./models";
import {
  carryReasoningSetting,
  disablesThinkingForToolRepair,
  type ReasoningInput,
  resolveReasoningSetting,
} from "./reasoning";
import { type AIAuthConfig, getProviderModel } from "./utils";

const log = scopedLogger(() => createLogger("ai.model-fallback"));

/** Consecutive rate-limited calls the primary is retried for before a call moves to the fallback. */
const PRIMARY_RATE_LIMIT_RETRIES = 2;

/**
 * The provider-options namespace the wrapper owns. On a call it carries the
 * caller's intent; on a reasoning part, the model that wrote it. The wrapper
 * removes it before a provider sees the call.
 */
const NAMESPACE = "apexModelFallback";

/** Provider options marking a tool-repair call, so a model it is re-sent to applies repair's reasoning policy. */
export const TOOL_REPAIR_CALL: SharedV3ProviderOptions = {
  [NAMESPACE]: { toolRepair: true },
};

export interface ModelFallbackOptions extends ReasoningInput {
  /** Apex id of the wrapped model; its reasoning setting is carried to the fallback. */
  primaryModel: AIModel;
  fallbackModel: AIModel;
  /** Builds the model that serves `fallbackModel`, on the first switch; defaults to its provider model. */
  createFallbackLanguageModel?: () => LanguageModelV3;
  authConfig?: AIAuthConfig;
  /** The host's trusted workspace, logged with a switch; defaults to `authConfig.workspaceId`. */
  workspaceId?: string;
  sessionId?: string;
}

interface FallbackControl {
  serving(): AIModel;
  restore(servedBy: string | undefined): void;
}

const controls = new WeakMap<LanguageModelV3, FallbackControl>();

/** The model now serving `model`'s calls, when `model` came from {@link withModelFallback}. */
export function servingModelOf(model: LanguageModelV3): AIModel | undefined {
  return controls.get(model)?.serving();
}

/**
 * Restores a switch the wrapper made before a host replayed its responses
 * without calling it: pass the `response.modelId` of each replayed response.
 * The fallback's id keeps `model` on the fallback for the rest of its calls; any
 * other id changes nothing. A no-op for a model that is not a fallback wrapper.
 */
export function restoreModelFallback(
  model: LanguageModelV3,
  servedBy: string | undefined,
): void {
  controls.get(model)?.restore(servedBy);
}

type WithProviderOptions = { providerOptions?: SharedV3ProviderOptions };
type Part = WithProviderOptions & { type: string };

function withoutNamespace(
  options: SharedV3ProviderOptions | undefined,
): SharedV3ProviderOptions | undefined {
  if (!options || !(NAMESPACE in options)) return options;
  const { [NAMESPACE]: _owned, ...rest } = options;
  return Object.keys(rest).length > 0 ? rest : undefined;
}

function authorOf(part: Part): unknown {
  return (part.providerOptions?.[NAMESPACE] as { servedBy?: unknown })
    ?.servedBy;
}

function withProviderOptions<T extends WithProviderOptions>(
  value: T,
  providerOptions: SharedV3ProviderOptions | undefined,
): T {
  const { providerOptions: _old, ...plain } = value;
  return (
    providerOptions === undefined ? plain : { ...plain, providerOptions }
  ) as T;
}

/**
 * The prompt as `modelId` may receive it: reasoning another model wrote (its
 * signatures belong to that model) is removed. A `neutral` prompt also drops
 * reasoning of unknown origin and every other provider option, such as the
 * primary's cache points.
 */
function promptFor(
  prompt: LanguageModelV3Prompt,
  modelId: AIModel,
  neutral: boolean,
): LanguageModelV3Prompt {
  return prompt.flatMap((message) => {
    const bound = <T extends WithProviderOptions>(value: T) =>
      withProviderOptions(
        value,
        neutral ? undefined : withoutNamespace(value.providerOptions),
      );
    if (typeof message.content === "string") return [bound(message)];
    const content = (message.content as Part[]).flatMap((part) => {
      if (part.type !== "reasoning") return [bound(part)];
      const author = authorOf(part);
      if (author === modelId || (author === undefined && !neutral))
        return [
          withProviderOptions(part, withoutNamespace(part.providerOptions)),
        ];
      return [];
    });
    if (content.length === 0 && message.content.length > 0) return [];
    return [
      {
        ...bound(message),
        content,
      } as unknown as LanguageModelV3Prompt[number],
    ];
  });
}

/**
 * Tags reasoning with the model that wrote it. The SDK keeps a block's last
 * metadata, so a delta or end that carries none (a Bedrock end after the signed
 * delta) is left without one rather than replacing the signature.
 */
function writtenBy<
  T extends { type: string; providerMetadata?: SharedV3ProviderOptions },
>(part: T, modelId: AIModel): T {
  if (
    !part.type.startsWith("reasoning") ||
    (part.type !== "reasoning" &&
      part.type !== "reasoning-start" &&
      part.providerMetadata === undefined)
  )
    return part;
  return {
    ...part,
    providerMetadata: {
      ...part.providerMetadata,
      [NAMESPACE]: { servedBy: modelId },
    },
  };
}

/** The fallback's own cache points, where a conversation puts them: the system prompt and the last message. */
function withFallbackCachePoints(
  prompt: LanguageModelV3Prompt,
  fallbackModel: AIModel,
): LanguageModelV3Prompt {
  const breakpoint = cacheBreakpointFor(fallbackModel);
  if (!breakpoint) return prompt;
  // Cache points are message-level provider options, the same on both message shapes.
  const messages = prompt as unknown as ModelMessage[];
  const systemAt = messages.findIndex((message) => message.role === "system");
  return withCachedLastMessage(
    messages.map((message, i) =>
      i === systemAt
        ? (withCachedLastMessage([message], breakpoint)[0] ?? message)
        : message,
    ),
    breakpoint,
  ) as unknown as LanguageModelV3Prompt;
}

/**
 * The SDK prepares attachments for the primary's `supportedUrls`. Running its own
 * preparation again for `model` downloads the URLs only the primary accepts.
 */
async function withAttachmentsFor(
  prompt: LanguageModelV3Prompt,
  model: LanguageModelV3,
): Promise<LanguageModelV3Prompt> {
  const messages = prompt.map((message) =>
    message.role !== "user"
      ? message
      : {
          ...message,
          content: message.content.map((part) =>
            // The SDK detects a downloaded image's real type only from an image part.
            part.type === "file" && part.mediaType === "image/*"
              ? {
                  type: "image",
                  image: part.data,
                  providerOptions: part.providerOptions,
                }
              : part,
          ),
        },
  ) as unknown as ModelMessage[];
  return convertToLanguageModelPrompt({
    prompt: { system: undefined, messages },
    supportedUrls: await model.supportedUrls,
    download: undefined,
  });
}

/** Stream parts that carry the model's text or tool calls; a call that produced one is never switched. */
const OUTPUT_PARTS = new Set<LanguageModelV3StreamPart["type"]>([
  "text-delta",
  "tool-input-start",
  "tool-call",
  "file",
]);

/**
 * Wraps `model` so a call the provider still rejects as rate limited or
 * overloaded (429, 503, 529) after two consecutive retries is re-sent to
 * `fallbackModel`. Retries are the caller's own: the wrapper counts consecutive
 * throttled calls and answers the third from the fallback; any other outcome
 * restarts the count. A throttle streamed before any text or tool call counts
 * too; the third one still fails its own stream, and the caller's retry goes to
 * the fallback. A throttle after text or a tool call never counts. Once switched,
 * every later call on this instance goes to the fallback, and there is no second
 * fallback. Responses report the Apex id of the
 * model that served them as `modelId`, and tag the reasoning each model writes,
 * so neither model is sent reasoning the other wrote.
 */
export function withModelFallback(
  model: LanguageModelV3,
  options: ModelFallbackOptions,
): LanguageModelV3 {
  const { primaryModel, fallbackModel, authConfig } = options;
  const customProviders = authConfig?.customProviders;
  let fallback: LanguageModelV3 | undefined;
  const fallbackLanguageModel = () =>
    (fallback ??=
      options.createFallbackLanguageModel?.() ??
      getProviderModel(fallbackModel, authConfig));
  let throttledCalls = 0;
  let switched = false;

  const primaryParams = (
    params: LanguageModelV3CallOptions,
  ): LanguageModelV3CallOptions => ({
    ...params,
    prompt: promptFor(params.prompt, primaryModel, false),
    providerOptions: withoutNamespace(params.providerOptions),
  });

  const fallbackParams = async (
    params: LanguageModelV3CallOptions,
  ): Promise<LanguageModelV3CallOptions> => {
    if (fallbackModel === primaryModel) return primaryParams(params);
    // Structured calls are one-shot, and Apex sends them uncached on the primary too.
    const structured = params.responseFormat?.type === "json";
    const toolRepair =
      (params.providerOptions?.[NAMESPACE] as { toolRepair?: unknown })
        ?.toolRepair === true;
    const reasoning =
      toolRepair &&
      disablesThinkingForToolRepair(fallbackModel, customProviders)
        ? "disabled"
        : carryReasoningSetting(
            fallbackModel,
            resolveReasoningSetting(primaryModel, {
              ...options,
              customProviders,
            }),
            customProviders,
          );
    const maxOutputTokens =
      params.maxOutputTokens === undefined
        ? undefined
        : Math.min(
            params.maxOutputTokens,
            getMaxOutputTokens(
              fallbackModel,
              customProviders,
              authConfig?.hoonifyModels,
              authConfig?.ollama,
            ),
          );
    const prompt = await withAttachmentsFor(
      promptFor(params.prompt, fallbackModel, true),
      fallbackLanguageModel(),
    );
    return {
      ...params,
      prompt: structured
        ? prompt
        : withFallbackCachePoints(prompt, fallbackModel),
      maxOutputTokens,
      providerOptions: mergeProviderOptions(
        buildReasoningProviderOptions(fallbackModel, {
          ...options,
          reasoning,
          customProviders,
          maxOutputTokens,
        }),
        structured
          ? buildOpenRouterStructuredProviderOptions(fallbackModel)
          : buildOpenRouterProviderOptions(fallbackModel),
      ),
    };
  };

  /** Counts a failed primary call; true once the primary is given up for the fallback. */
  const primaryFailed = (
    error: unknown,
    { abortSignal }: LanguageModelV3CallOptions,
  ): boolean => {
    if (abortSignal?.aborted || classifyModelError(error) !== "throttle") {
      throttledCalls = 0;
      return false;
    }
    if (++throttledCalls <= PRIMARY_RATE_LIMIT_RETRIES) return false;
    if (!switched)
      log.warn("Model rate limited; switching to its fallback model", {
        workspaceId: options.workspaceId ?? authConfig?.workspaceId,
        sessionId: options.sessionId,
        primaryModel,
        fallbackModel,
        status: httpErrorStatus(error),
        error: error instanceof Error ? error.message : String(error),
      });
    switched = true;
    return true;
  };
  const primaryAnswered = () => {
    throttledCalls = 0;
  };

  async function serve<T>(
    params: LanguageModelV3CallOptions,
    onPrimary: (params: LanguageModelV3CallOptions) => PromiseLike<T>,
    onFallback: (params: LanguageModelV3CallOptions) => PromiseLike<T>,
  ): Promise<T> {
    if (!switched) {
      try {
        return await onPrimary(primaryParams(params));
      } catch (error) {
        if (!primaryFailed(error, params)) throw error;
      }
    }
    return onFallback(await fallbackParams(params));
  }

  const generatedBy = (
    result: LanguageModelV3GenerateResult,
    modelId: AIModel,
  ): LanguageModelV3GenerateResult => ({
    ...result,
    content: result.content.map(
      (part): LanguageModelV3Content => writtenBy(part, modelId),
    ),
    response: { ...result.response, modelId },
  });

  /** `outcome` is told once how the call went: at its first output, its end or its failure. */
  const streamedBy = (
    result: LanguageModelV3StreamResult,
    modelId: AIModel,
    outcome?: { answered: () => void; failed: (error: unknown) => void },
  ): LanguageModelV3StreamResult => {
    let announced = false;
    let pending = outcome;
    const answered = () => {
      pending?.answered();
      pending = undefined;
    };
    const failed = (error: unknown) => {
      pending?.failed(error);
      pending = undefined;
    };
    const reader = result.stream.getReader();
    // Pulled rather than piped, so a cancel waits for the provider stream and rejects when its cleanup fails.
    return {
      ...result,
      stream: new ReadableStream<LanguageModelV3StreamPart>({
        async pull(controller) {
          const next = await reader.read().catch((error: unknown) => {
            failed(error);
            throw error;
          });
          if (next.done) {
            answered();
            controller.close();
            return;
          }
          const part = next.value;
          if (part.type === "error") failed(part.error);
          else if (OUTPUT_PARTS.has(part.type)) answered();
          if (!announced && part.type !== "stream-start") {
            announced = true;
            controller.enqueue({ type: "response-metadata", modelId });
          }
          controller.enqueue(
            part.type === "response-metadata"
              ? { ...part, modelId }
              : writtenBy(part, modelId),
          );
        },
        cancel: (reason) => {
          answered();
          return reader.cancel(reason);
        },
      }),
    };
  };

  const wrapped = wrapLanguageModel({
    model,
    middleware: {
      specificationVersion: "v3",
      wrapGenerate: ({ params }) =>
        serve(
          params,
          async (params) => {
            const result = await model.doGenerate(params);
            primaryAnswered();
            return generatedBy(result, primaryModel);
          },
          async (params) =>
            generatedBy(
              await fallbackLanguageModel().doGenerate(params),
              fallbackModel,
            ),
        ),
      wrapStream: ({ params }) =>
        serve(
          params,
          async (params) =>
            streamedBy(await model.doStream(params), primaryModel, {
              answered: primaryAnswered,
              failed: (error) => primaryFailed(error, params),
            }),
          async (params) =>
            streamedBy(
              await fallbackLanguageModel().doStream(params),
              fallbackModel,
            ),
        ),
    },
  });
  controls.set(wrapped, {
    serving: () => (switched ? fallbackModel : primaryModel),
    restore: (servedBy) => {
      if (servedBy === fallbackModel && fallbackModel !== primaryModel)
        switched = true;
    },
  });
  return wrapped;
}
