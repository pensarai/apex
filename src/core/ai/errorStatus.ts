import { NoObjectGeneratedError, RetryError } from "ai";
import {
  CompactionRejectedError,
  ContextLengthError,
  ContextLengthExhaustedError,
  InStreamCompactionRequired,
} from "./contextErrors";
import { PENSAR_SPEND_LIMIT_ERROR_CODE } from "./providers/pensar";
import { isStreamTransportError } from "./streamTransportError";

const THROTTLING_STATUSES = new Set([429, 503, 529]);

/** The error and what it wraps, outermost first: a RetryError's last attempt, else its cause. */
function* wrappedErrors(error: unknown): Generator<object> {
  for (
    let current = error, depth = 0;
    typeof current === "object" && current !== null && depth < 6;
    depth++
  ) {
    yield current;
    current = RetryError.isInstance(current)
      ? current.lastError
      : (current as { cause?: unknown }).cause;
  }
}

function ownHttpErrorStatus(error: object): number | undefined {
  const { statusCode, $metadata } = error as {
    statusCode?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  };
  const status =
    typeof statusCode === "number" ? statusCode : $metadata?.httpStatusCode;
  return typeof status === "number" && status >= 400 ? status : undefined;
}

/**
 * The failing HTTP status a provider error carries, from the AI SDK or the AWS
 * SDK, read through a RetryError or another error that wraps it.
 */
export function httpErrorStatus(error: unknown): number | undefined {
  for (const wrapped of wrappedErrors(error)) {
    const status = ownHttpErrorStatus(wrapped);
    if (status !== undefined) return status;
  }
  return undefined;
}

export function isSpendLimitError(error: unknown): boolean {
  for (const wrapped of wrappedErrors(error)) {
    if ((wrapped as { code?: unknown }).code === PENSAR_SPEND_LIMIT_ERROR_CODE)
      return true;
  }
  return false;
}

export type ModelErrorKind =
  | "throttle"
  | "context_overflow"
  | "retryable"
  | "terminal";

/**
 * The statuses providers send for a request too large for the model: 400 from
 * Anthropic, Bedrock (ValidationException), OpenAI, Google and OpenAI-compatible
 * gateways, and 413 for an oversized body.
 */
const OVERSIZED_REQUEST_STATUSES = new Set([400, 413]);

/**
 * What a failed model call means for its caller. An error raised in-process
 * is decided by its type. A provider error is read from its terminal HTTP status
 * first; its message text is consulted only with no status, for a context
 * overflow under a status that means an oversized request, and for a throttle
 * under a 500, which SDKs also report for an error the provider streams after
 * a 200. A throttle is never a context overflow; a spend limit is terminal.
 */
export function classifyModelError(error: unknown): ModelErrorKind {
  const own = ownErrorKind(error);
  if (own) return own;
  if (isSpendLimitError(error)) return "terminal";
  const status = httpErrorStatus(error);
  if (status === undefined) {
    if (saysThrottled(error)) return "throttle";
    if (saysContextOverflow(error)) return "context_overflow";
    return isStreamTransportError(error) ? "retryable" : "terminal";
  }
  if (THROTTLING_STATUSES.has(status)) return "throttle";
  if (OVERSIZED_REQUEST_STATUSES.has(status))
    return saysContextOverflow(error) ? "context_overflow" : "terminal";
  if (status < 500) return "terminal";
  if (status === 500 && saysThrottled(error)) return "throttle";
  return "retryable";
}

/**
 * Errors raised in-process are judged by their type, never their text: Apex's
 * own, and the SDK's rejection of an answer the model gave, whose text is the
 * model's output.
 */
function ownErrorKind(error: unknown): ModelErrorKind | undefined {
  for (const wrapped of wrappedErrors(error)) {
    if (
      wrapped instanceof ContextLengthExhaustedError ||
      NoObjectGeneratedError.isInstance(wrapped)
    )
      return "terminal";
    if (
      wrapped instanceof InStreamCompactionRequired ||
      wrapped instanceof CompactionRejectedError ||
      wrapped instanceof ContextLengthError
    )
      return "context_overflow";
  }
  return undefined;
}

interface ErrorText {
  message: string;
  name: string;
  code: string;
  opaque: string;
}

function describedBy(
  error: unknown,
  matches: (text: ErrorText) => boolean,
): boolean {
  for (const wrapped of wrappedErrors(error)) {
    // A provider's error record keeps its text at `{ error: { message } }`.
    const nested = (wrapped as { error?: unknown }).error;
    if (
      typeof nested === "object" &&
      nested !== null &&
      describedBy(nested, matches)
    )
      return true;
    const { message, name, code } = wrapped as Record<string, unknown>;
    const text: ErrorText = {
      message: typeof message === "string" ? message.toLowerCase() : "",
      name: typeof name === "string" ? name.toLowerCase() : "",
      code: typeof code === "string" ? code.toLowerCase() : "",
      opaque: "",
    };
    // Opaque Bedrock stream records carry their text only in their string form.
    if (!text.message && !text.name)
      text.opaque = String(wrapped).toLowerCase();
    if (matches(text)) return true;
  }
  return false;
}

const saysThrottled = (error: unknown) =>
  describedBy(
    error,
    ({ message, name, code, opaque }) =>
      [
        "too many tokens",
        "rate limit",
        "request rate",
        "throttl",
        "overloaded",
        "too many requests",
        "please wait",
        "service unavailable",
      ].some((phrase) => message.includes(phrase)) ||
      ["throttl", "toomanyrequests", "serviceunavailable"].some((phrase) =>
        name.includes(phrase),
      ) ||
      ["rate_limit_exceeded", "throttling", "429"].includes(code) ||
      ["throttl", "too many", "request rate"].some((phrase) =>
        opaque.includes(phrase),
      ),
  );

const OUTPUT_LIMIT_MESSAGE =
  "maximum tokens you requested exceeds the model limit";

const saysContextOverflow = (error: unknown) =>
  // Reducing input cannot repair an invalid output-token request.
  !describedBy(error, ({ message }) =>
    message.includes(OUTPUT_LIMIT_MESSAGE),
  ) &&
  describedBy(
    error,
    ({ message, code }) =>
      [
        "context length",
        "context_length",
        "context window",
        "input exceeds",
        "too long",
        "token limit",
        "maximum context",
        "tokens_exceeded",
        "maximum token",
      ].some((phrase) => message.includes(phrase)) ||
      code === "context_length_exceeded" ||
      code === "tokens_exceeded",
  );
