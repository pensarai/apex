const CONNECTION_ERRORS = new Set([
  "ECONNRESET",
  "ECONNABORTED",
  "ETIMEDOUT",
  "EPIPE",
  "UND_ERR_SOCKET",
  "UND_ERR_CONNECT_TIMEOUT",
]);

const TRANSPORT_ERROR_NAMES = new Set(["InferenceBodyStallError"]);

export function isStreamTransportError(error: unknown): boolean {
  let connectionError = false;
  for (let cause = error, depth = 0; cause != null && depth < 6; depth++) {
    if (typeof cause !== "object") return false;
    const value = cause as {
      name?: unknown;
      code?: unknown;
      statusCode?: unknown;
      cause?: unknown;
    };
    if (value.name === "AbortError" || typeof value.statusCode === "number")
      return false;
    if (
      (typeof value.code === "string" && CONNECTION_ERRORS.has(value.code)) ||
      (typeof value.name === "string" && TRANSPORT_ERROR_NAMES.has(value.name))
    )
      connectionError = true;
    cause = value.cause;
  }
  return connectionError;
}
