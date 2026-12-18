import { RetryError } from "ai";
import { PENSAR_SPEND_LIMIT_ERROR_CODE } from "./providers/pensar";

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

/**
 * What the error's HTTP status says about throttling: `true` for 429, 503 and
 * 529, `false` for any other 4xx, and `undefined` when only the message can
 * tell, as for a 500 (SDKs also report an error the provider streams after a
 * 200 as a 500). A spend limit is never throttling, whatever its status.
 */
export function throttlingStatus(error: unknown): boolean | undefined {
  if (isSpendLimitError(error)) return false;
  const status = httpErrorStatus(error);
  if (status === undefined) return undefined;
  if (THROTTLING_STATUSES.has(status)) return true;
  return status < 500 ? false : undefined;
}
