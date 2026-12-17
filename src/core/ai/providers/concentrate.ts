import { createOpenAI } from "@ai-sdk/openai";
import {
  APICallError,
  type LanguageModelV3,
  type LanguageModelV3CallOptions,
} from "@ai-sdk/provider";

import { getClaudeCapabilities } from "../models";
import type { ReasoningEffort } from "../reasoning";

export const CONCENTRATE_BASE_URL = "https://api.concentrate.ai/v1";
export const CONCENTRATE_GLM_5_3_MODEL_ID = "concentrate:glm-5.3";
// Concentrate routes each reasoning effort only to upstreams that accept it.
export const CONCENTRATE_REASONING_MODEL_IDS: ReadonlySet<string> = new Set([
  "concentrate:mimo-v2.6-pro",
  "concentrate:kimi-k3",
  "concentrate:kimi-k3-1-pro",
  "concentrate:qwen3.8-max",
  "concentrate:qwen3.8-27b",
  "concentrate:deepseek-v4-1-flash",
  "concentrate:deepseek-v4-1-flash-1017",
  "concentrate:deepseek-v4-pro-0813",
]);

// Published per-upstream efforts from https://api.concentrate.ai/v1/models.
export const CONCENTRATE_QWEN_REASONING_EFFORTS: Readonly<
  Record<string, readonly ReasoningEffort[]>
> = {
  "concentrate:qwen3.5-27b": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.5-9b": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.6-27b": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.7-max": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.7-plus": ["none", "medium"],
  "concentrate:qwen3.7-flash": ["none", "medium"],
  "concentrate:qwen3.8-flash": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
  ],
  "concentrate:qwen3.8-omni-flash": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.6-plus": ["none", "medium"],
  "concentrate:qwen3.6-flash": ["none", "medium"],
  "concentrate:qwen3.6-35b": ["none", "low", "medium", "high"],
  "concentrate:qwen3.5-122b-a10b": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.5-plus": ["none", "medium"],
  "concentrate:qwen3.5-flash": ["none", "medium"],
  "concentrate:qwen3.5-397b-a17b": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
  "concentrate:qwen3.5-35b-a3b": [
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
  ],
};

const RETRYABLE_STATUSES = new Set([424, 429, 500, 503, 504, 529]);
const ERROR_BODY_TIMEOUT_MS = 5_000;

export type ConcentrateFetch = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

type ConcentrateErrorBody = {
  error?: string | { message?: string };
  message?: string;
  model?: string;
};

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function responseHeaders(headers: Headers): Record<string, string> {
  const result: Record<string, string> = {};
  headers.forEach((value, key) => {
    result[key] = value;
  });
  return result;
}

function parseErrorBody(body: string): {
  data?: ConcentrateErrorBody;
  message?: string;
} {
  try {
    const data = JSON.parse(body) as ConcentrateErrorBody;
    const nested =
      typeof data.error === "object" ? data.error.message : undefined;
    const direct = typeof data.error === "string" ? data.error : undefined;
    return { data, message: data.message ?? nested ?? direct };
  } catch {
    return {};
  }
}

async function readErrorBody(
  response: Response,
  signal?: AbortSignal | null,
): Promise<string> {
  signal?.throwIfAborted();
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let timeout: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  const interrupted = new Promise<never>((_, reject) => {
    timeout = setTimeout(
      () => reject(new Error("Concentrate error response body read timed out")),
      ERROR_BODY_TIMEOUT_MS,
    );
    onAbort = () => reject(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
  const read = async () => {
    let body = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) return body + decoder.decode();
      body += decoder.decode(value, { stream: true });
    }
  };

  try {
    return await Promise.race([read(), interrupted]);
  } catch (error) {
    // A pending read locks the body; cancel through its reader without waiting.
    void reader.cancel(error).catch(() => {});
    throw error;
  } finally {
    clearTimeout(timeout);
    if (onAbort) signal?.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }
}

export function createConcentrateFetch(
  fetchFn: ConcentrateFetch = (input, init) => globalThis.fetch(input, init),
): ConcentrateFetch {
  return async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const response = await fetchFn(input, init);
    if (response.ok) return response;

    let body = "";
    let bodyReadError: unknown;
    try {
      body = await readErrorBody(response, init?.signal);
      init?.signal?.throwIfAborted();
    } catch (error) {
      if (init?.signal?.aborted) {
        throw init.signal.reason ?? error;
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw error;
      }
      bodyReadError = error;
    }
    const parsed = parseErrorBody(body);
    throw new APICallError({
      message:
        parsed.message ??
        `Concentrate request failed with HTTP ${response.status}`,
      url: requestUrl(input),
      requestBodyValues: undefined,
      statusCode: response.status,
      responseHeaders: responseHeaders(response.headers),
      responseBody: body,
      data: parsed.data,
      cause: bodyReadError,
      isRetryable: RETRYABLE_STATUSES.has(response.status),
    });
  };
}

function withConcentrateDefaults(
  model: LanguageModelV3,
  forceReasoning: boolean,
): LanguageModelV3 {
  const withDefaults = (
    options: LanguageModelV3CallOptions,
  ): LanguageModelV3CallOptions => ({
    ...options,
    providerOptions: {
      ...options.providerOptions,
      openai: {
        ...options.providerOptions?.openai,
        store: false,
        ...(forceReasoning
          ? { forceReasoning: true, reasoningSummary: "auto" }
          : {}),
      },
    },
  });

  return {
    specificationVersion: model.specificationVersion,
    provider: model.provider,
    modelId: model.modelId,
    supportedUrls: model.supportedUrls,
    doGenerate: (options) => model.doGenerate(withDefaults(options)),
    doStream: (options) => model.doStream(withDefaults(options)),
  };
}

export function createConcentrateModel(
  modelId: string,
  options: { apiKey?: string; fetch?: ConcentrateFetch },
): LanguageModelV3 {
  const apiKey = options.apiKey?.trim();
  if (!apiKey) {
    throw new Error(
      "Concentrate is not configured. Set CONCENTRATE_API_KEY first.",
    );
  }
  if (!modelId.startsWith("concentrate:")) {
    throw new Error(
      `Concentrate model IDs must start with "concentrate:": ${modelId}`,
    );
  }

  const upstreamModelId = modelId.slice("concentrate:".length);
  if (!upstreamModelId) {
    throw new Error("Concentrate model ID cannot be empty.");
  }

  const concentrate = createOpenAI({
    name: "concentrate",
    apiKey,
    baseURL: CONCENTRATE_BASE_URL,
    fetch: createConcentrateFetch(options.fetch) as unknown as typeof fetch,
  });
  return withConcentrateDefaults(
    concentrate.responses(upstreamModelId),
    modelId === CONCENTRATE_GLM_5_3_MODEL_ID ||
      CONCENTRATE_REASONING_MODEL_IDS.has(modelId) ||
      !!CONCENTRATE_QWEN_REASONING_EFFORTS[modelId] ||
      /^gpt-6[.-]/.test(upstreamModelId) ||
      !!getClaudeCapabilities(modelId),
  );
}
