import type {
  LanguageModelV3,
  LanguageModelV3CallOptions,
  LanguageModelV3Prompt,
  LanguageModelV3StreamPart,
} from "@ai-sdk/provider";
import { type ModelMessage, wrapLanguageModel } from "ai";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";
import {
  type AIModel,
  buildOpenRouterProviderOptions,
  buildOpenRouterStructuredProviderOptions,
  buildReasoningProviderOptions,
  checkIfRateLimitError,
  mergeProviderOptions,
} from "./ai";
import { cacheBreakpointFor, withCachedLastMessage } from "./caching";
import { getMaxOutputTokens } from "./models";
import {
  carryReasoningSetting,
  type ReasoningInput,
  resolveReasoningSetting,
} from "./reasoning";
import { type AIAuthConfig, getProviderModel } from "./utils";

const log = scopedLogger(() => createLogger("ai.model-fallback"));

/** Consecutive rate-limited calls the primary is retried for before a call moves to the fallback. */
const PRIMARY_RATE_LIMIT_RETRIES = 2;
const RATE_LIMIT_STATUSES = new Set([429, 503, 529]);

export interface ModelFallbackOptions extends ReasoningInput {
  /** Apex id of the wrapped model; its reasoning setting is carried to the fallback. */
  primaryModel: AIModel;
  fallbackModel: AIModel;
  /** Builds the model that serves `fallbackModel`, on the first switch; defaults to its provider model. */
  createFallbackLanguageModel?: () => LanguageModelV3;
  authConfig?: AIAuthConfig;
  sessionId?: string;
}

function failingStatus(error: unknown): number | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  const { statusCode, $metadata } = error as {
    statusCode?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  };
  const status =
    typeof statusCode === "number" ? statusCode : $metadata?.httpStatusCode;
  return typeof status === "number" && status >= 400 ? status : undefined;
}

/** A failing HTTP status decides over the message: a 403 that says "please wait" is not a rate limit. */
function isRateLimited(error: unknown): boolean {
  const status = failingStatus(error);
  return (
    (status === undefined || RATE_LIMIT_STATUSES.has(status)) &&
    checkIfRateLimitError(error)
  );
}

/** Reasoning parts and provider options (signatures, cache points) belong to the model that wrote them. */
function modelNeutralPrompt(
  prompt: LanguageModelV3Prompt,
): LanguageModelV3Prompt {
  return prompt.flatMap((message) => {
    const { providerOptions: _bound, ...plain } = message;
    if (typeof plain.content === "string") return [plain];
    const content = (plain.content as Array<{ type: string }>)
      .filter((part) => part.type !== "reasoning")
      .map((part) => {
        const { providerOptions: _partBound, ...unbound } = part as {
          providerOptions?: unknown;
        };
        return unbound;
      });
    if (content.length === 0 && plain.content.length > 0) return [];
    return [{ ...plain, content } as LanguageModelV3Prompt[number]];
  });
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
 * Wraps `model` so a call the provider still rejects as rate limited or
 * overloaded (429, 503, 529) after two retries is re-sent to `fallbackModel`.
 * Retries are the caller's own: the wrapper counts consecutive throttled calls
 * and answers the third from the fallback. Once switched, every later call on
 * this instance goes to the fallback, and there is no second fallback.
 * A throttle inside a stream that has already started is not switched.
 * Responses report the Apex id of the model that served them as `modelId`.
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

  const fallbackParams = (
    params: LanguageModelV3CallOptions,
  ): LanguageModelV3CallOptions => {
    if (fallbackModel === primaryModel) return params;
    // Structured calls are one-shot, and Apex sends them uncached on the primary too.
    const structured = params.responseFormat?.type === "json";
    const reasoning = carryReasoningSetting(
      fallbackModel,
      resolveReasoningSetting(primaryModel, { ...options, customProviders }),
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
    return {
      ...params,
      prompt: structured
        ? modelNeutralPrompt(params.prompt)
        : withFallbackCachePoints(
            modelNeutralPrompt(params.prompt),
            fallbackModel,
          ),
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

  async function serve<T>(
    params: LanguageModelV3CallOptions,
    onPrimary: () => PromiseLike<T>,
    onFallback: (params: LanguageModelV3CallOptions) => PromiseLike<T>,
    servedBy: (result: T, modelId: AIModel) => T,
  ): Promise<T> {
    if (!switched) {
      try {
        const result = await onPrimary();
        throttledCalls = 0;
        return servedBy(result, primaryModel);
      } catch (error) {
        if (!isRateLimited(error) || params.abortSignal?.aborted) throw error;
        if (++throttledCalls <= PRIMARY_RATE_LIMIT_RETRIES) throw error;
        switched = true;
        log.warn("Model rate limited; switching to its fallback model", {
          workspaceId: authConfig?.workspaceId,
          sessionId: options.sessionId,
          primaryModel,
          fallbackModel,
          status: failingStatus(error),
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    return servedBy(await onFallback(fallbackParams(params)), fallbackModel);
  }

  return wrapLanguageModel({
    model,
    middleware: {
      specificationVersion: "v3",
      wrapGenerate: ({ doGenerate, params }) =>
        serve(
          params,
          doGenerate,
          (params) => fallbackLanguageModel().doGenerate(params),
          (result, modelId) => ({
            ...result,
            response: { ...result.response, modelId },
          }),
        ),
      wrapStream: ({ doStream, params }) =>
        serve(
          params,
          doStream,
          (params) => fallbackLanguageModel().doStream(params),
          (result, modelId) => {
            let announced = false;
            return {
              ...result,
              stream: result.stream.pipeThrough(
                new TransformStream<
                  LanguageModelV3StreamPart,
                  LanguageModelV3StreamPart
                >({
                  transform(part, controller) {
                    if (!announced && part.type !== "stream-start") {
                      announced = true;
                      controller.enqueue({
                        type: "response-metadata",
                        modelId,
                      });
                    }
                    controller.enqueue(
                      part.type === "response-metadata"
                        ? { ...part, modelId }
                        : part,
                    );
                  },
                }),
              ),
            };
          },
        ),
    },
  });
}
