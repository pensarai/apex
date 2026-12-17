const ERROR_BODY_TIMEOUT_MS = 5_000;

export async function readErrorResponseBody(
  response: Response,
  signal?: AbortSignal | null,
): Promise<{ body: string; cause?: unknown }> {
  signal?.throwIfAborted();
  if (!response.body) return { body: "" };
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const timeoutError = new Error("Error response body read timed out");
  let body = "";
  let timeout: ReturnType<typeof setTimeout> | undefined;
  const onAbort = () => rejectInterrupt(signal?.reason);
  let rejectInterrupt: (reason: unknown) => void;
  const interrupted = new Promise<never>((_, reject) => {
    rejectInterrupt = reject;
    timeout = setTimeout(() => reject(timeoutError), ERROR_BODY_TIMEOUT_MS);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
  const read = async () => {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return body + decoder.decode();
      body += decoder.decode(value, { stream: true });
    }
  };

  try {
    const completeBody = await Promise.race([read(), interrupted]);
    signal?.throwIfAborted();
    return { body: completeBody };
  } catch (cause) {
    // The pending read locks the body; cancel through its reader without waiting.
    void reader.cancel(cause).catch(() => {});
    signal?.throwIfAborted();
    if (cause instanceof Error && cause.name === "AbortError") throw cause;
    if (cause === timeoutError) {
      try {
        JSON.parse(body);
        return { body, cause };
      } catch {
        // An incomplete payload is not safe to interpret as a provider error.
      }
    }
    return { body: "", cause };
  } finally {
    clearTimeout(timeout);
    signal?.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }
}
