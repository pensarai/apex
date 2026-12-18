import { PENSAR_SPEND_LIMIT_ERROR_CODE } from "./providers/pensar";

const THROTTLING_STATUSES = new Set([429, 503, 529]);

/** The failing HTTP status a provider error carries, from the AI SDK or the AWS SDK. */
export function httpErrorStatus(error: unknown): number | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  const { statusCode, $metadata } = error as {
    statusCode?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  };
  const status =
    typeof statusCode === "number" ? statusCode : $metadata?.httpStatusCode;
  return typeof status === "number" && status >= 400 ? status : undefined;
}

export function isSpendLimitError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === PENSAR_SPEND_LIMIT_ERROR_CODE
  );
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
