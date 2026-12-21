import {
  APICallError,
  NoObjectGeneratedError,
  RetryError,
  TypeValidationError,
} from "ai";
import { describe, expect, it } from "vitest";
import {
  CompactionRejectedError,
  ContextLengthError,
  ContextLengthExhaustedError,
  InStreamCompactionRequired,
  LatestUserMessageExceedsContextError,
  PendingApprovalExceedsContextError,
} from "./contextErrors";
import type { FitContextResult } from "./contextManagement";
import { classifyModelError, type ModelErrorKind } from "./errorStatus";
import { PENSAR_SPEND_LIMIT_ERROR_CODE } from "./providers/pensar";

function apiError(statusCode: number | undefined, message: string) {
  return new APICallError({
    message,
    url: "https://example.test",
    requestBodyValues: {},
    statusCode,
  });
}

const awsError = (status: number, name: string, message: string) =>
  Object.assign(new Error(message), {
    name,
    $metadata: { httpStatusCode: status },
  });

describe("classifyModelError", () => {
  it.each<[string, unknown, ModelErrorKind]>([
    [
      "a 429",
      apiError(429, "Too many tokens: token limit per minute"),
      "throttle",
    ],
    ["a 503", apiError(503, "prompt is too long"), "throttle"],
    ["a 529", apiError(529, "Overloaded"), "throttle"],
    [
      "Bedrock throttling",
      awsError(429, "ThrottlingException", "Too many tokens"),
      "throttle",
    ],
    [
      "an Anthropic 400 overflow",
      apiError(400, "prompt is too long: 250000 tokens > 200000 maximum"),
      "context_overflow",
    ],
    [
      "an OpenAI 400 overflow",
      apiError(400, "This model's maximum context length is 128000 tokens"),
      "context_overflow",
    ],
    [
      "a 413 that says the request is too long",
      apiError(413, "Request too long: maximum context exceeded"),
      "context_overflow",
    ],
    [
      "a Bedrock ValidationException overflow",
      awsError(
        400,
        "ValidationException",
        "Input is too long for requested model",
      ),
      "context_overflow",
    ],
    [
      "a 400 asking for too many output tokens",
      apiError(400, "The maximum tokens you requested exceeds the model limit"),
      "terminal",
    ],
    [
      "a 400 that is not an overflow",
      apiError(400, "Invalid model identifier"),
      "terminal",
    ],
    [
      "a 403 that mentions a token limit",
      apiError(403, "Request denied: token limit for this key exceeded"),
      "terminal",
    ],
    [
      "a 403 that says please wait",
      awsError(403, "AccessDeniedException", "Too many requests, please wait"),
      "terminal",
    ],
    [
      "a 401 that mentions context length",
      apiError(401, "context length"),
      "terminal",
    ],
    ["a 404 that says rate limit", apiError(404, "rate limit"), "terminal"],
    [
      "a 500 carrying an in-stream rate_limit_error",
      apiError(500, "rate_limit_error: Rate limit exceeded"),
      "throttle",
    ],
    [
      "a 500 that mentions a token limit",
      apiError(500, "Internal error near token limit"),
      "retryable",
    ],
    ["a 502", apiError(502, "Bad gateway"), "retryable"],
    [
      "an in-stream record that is too long",
      { message: "prompt is too long" },
      "context_overflow",
    ],
    [
      "an in-stream throttling record",
      { message: "ThrottlingException: Too many requests" },
      "throttle",
    ],
    [
      "an error code overflow",
      { message: "x", code: "context_length_exceeded" },
      "context_overflow",
    ],
    [
      "a connection reset",
      Object.assign(new Error("socket hang up"), { code: "ECONNRESET" }),
      "retryable",
    ],
    ["an unknown error", new Error("boom"), "terminal"],
    [
      "a spend limit with a 429",
      Object.assign(apiError(429, "Spend limit reached"), {
        code: PENSAR_SPEND_LIMIT_ERROR_CODE,
      }),
      "terminal",
    ],
    [
      "an OpenAI Responses overflow",
      apiError(400, "Your input exceeds the context window of this model"),
      "context_overflow",
    ],
    [
      "an overflow nested at error.message",
      { error: { message: "Your input exceeds the context window" } },
      "context_overflow",
    ],
    [
      "a 400 overflow nested at error.message",
      Object.assign(apiError(400, "Bad request"), {
        error: { message: "This model's maximum context window is exceeded" },
      }),
      "context_overflow",
    ],
    [
      "a 403 whose nested message exceeds the context window",
      Object.assign(apiError(403, "Forbidden"), {
        error: { message: "Your input exceeds the context window" },
      }),
      "terminal",
    ],
    [
      "a no-status throttle that also mentions the context window",
      { message: "Too many tokens: input exceeds the context window quota" },
      "throttle",
    ],
    [
      "a nested throttle that also mentions a token limit",
      { error: { message: "rate limit: token limit per minute" } },
      "throttle",
    ],
    ["a string throttle", "Rate limit exceeded", "throttle"],
    [
      "a string throttle that also mentions a token limit",
      "Rate limit exceeded: token limit per minute",
      "throttle",
    ],
    ["a string overflow", "prompt is too long", "context_overflow"],
    [
      "a string asking for too many output tokens",
      "The maximum tokens you requested exceeds the model limit",
      "terminal",
    ],
    ["an unknown string", "boom", "terminal"],
    [
      "a string cause",
      new Error("stream failed", { cause: "Overloaded" }),
      "throttle",
    ],
    ["a string nested at error", { error: "Too many requests" }, "throttle"],
    [
      "a 403 whose cause is a throttle string",
      Object.assign(apiError(403, "Forbidden"), { cause: "rate limit" }),
      "terminal",
    ],
    [
      "a record that carries its text only in its string form",
      { toString: () => "Rate limit exceeded" },
      "throttle",
    ],
    ["no error value", undefined, "terminal"],
  ])("classifies %s", (_, error, kind) => {
    expect(classifyModelError(error)).toBe(kind);
  });

  it.each<[string, (error: Error) => unknown]>([
    [
      "a RetryError's last attempt",
      (error) =>
        new RetryError({
          message: `Failed after 2 attempts. Last error: ${error.message}`,
          reason: "maxRetriesExceeded",
          errors: [apiError(429, "rate limit"), error],
        }),
    ],
    ["a cause", (error) => new Error("stream failed", { cause: error })],
  ])("classifies a wrapped error by %s's terminal status", (_, wrap) => {
    expect(
      classifyModelError(wrap(apiError(403, "token limit exceeded"))),
    ).toBe("terminal");
    expect(classifyModelError(wrap(apiError(400, "prompt is too long")))).toBe(
      "context_overflow",
    );
    expect(classifyModelError(wrap(apiError(429, "too long")))).toBe(
      "throttle",
    );
  });

  describe("a response the model answered, by its type rather than its text", () => {
    const invalidOutput = (text: string) =>
      new NoObjectGeneratedError({
        message: "No object generated: response did not match schema.",
        text,
        response: { id: "r", timestamp: new Date(0), modelId: "m" },
        usage: {
          inputTokens: 1,
          outputTokens: 1,
          totalTokens: 2,
        } as NoObjectGeneratedError["usage"] & object,
        finishReason: "stop",
        cause: new TypeValidationError({
          value: JSON.parse(text),
          cause: new Error("Invalid input"),
        }),
      });

    it.each([
      ["a rate limit", '{"finding":"no rate limit on login"}'],
      ["a context overflow", '{"finding":"username too long"}'],
    ])("classifies invalid output that mentions %s as terminal", (_, text) => {
      expect(classifyModelError(invalidOutput(text))).toBe("terminal");
    });
  });

  describe("an error Apex raised, by its type rather than its text", () => {
    it.each<[string, Error, ModelErrorKind]>([
      [
        "ContextLengthExhaustedError",
        new ContextLengthExhaustedError("context length token limit", 3),
        "terminal",
      ],
      [
        "PendingApprovalExceedsContextError",
        new PendingApprovalExceedsContextError(1),
        "terminal",
      ],
      [
        "LatestUserMessageExceedsContextError",
        new LatestUserMessageExceedsContextError(1),
        "terminal",
      ],
      [
        "InStreamCompactionRequired",
        new InStreamCompactionRequired({} as FitContextResult),
        "context_overflow",
      ],
      [
        "CompactionRejectedError",
        new CompactionRejectedError("summary rejected"),
        "context_overflow",
      ],
      [
        "ContextLengthError",
        new ContextLengthError("Prompt exceeds model context window: x"),
        "context_overflow",
      ],
    ])("classifies %s", (_, error, kind) => {
      expect(classifyModelError(error)).toBe(kind);
      expect(
        classifyModelError(new Error("stream failed", { cause: error })),
      ).toBe(kind);
    });
  });
});
