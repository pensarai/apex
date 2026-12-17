import {
  APICallError,
  type LanguageModelV3CallOptions,
} from "@ai-sdk/provider";
import { describe, expect, it, vi } from "vitest";
import {
  CONCENTRATE_BASE_URL,
  type ConcentrateFetch,
  createConcentrateFetch,
  createConcentrateModel,
} from "./concentrate";

function completedResponse(): Response {
  return new Response(
    JSON.stringify({
      id: "resp_1",
      created_at: 1_786_665_600,
      model: "fireworks/glm-5.3",
      output: [
        {
          type: "message",
          role: "assistant",
          id: "msg_1",
          content: [{ type: "output_text", text: "ok", annotations: [] }],
        },
      ],
      usage: {
        input_tokens: 12,
        input_tokens_details: { cached_tokens: 4 },
        output_tokens: 8,
        output_tokens_details: { reasoning_tokens: 3 },
      },
    }),
    {
      status: 200,
      headers: {
        "content-type": "application/json",
        "x-request-id": "req_123",
      },
    },
  );
}

describe("createConcentrateModel", () => {
  it("uses the Responses API with the bare model slug and safe defaults", async () => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        completedResponse(),
    );
    const model = createConcentrateModel("concentrate:glm-5.3", {
      apiKey: "sk-cn-test",
      fetch: fetchMock,
    });

    await model.doGenerate({
      prompt: [{ role: "user", content: [{ type: "text", text: "Say ok" }] }],
      providerOptions: { openai: { reasoningEffort: "high", store: true } },
    } satisfies LanguageModelV3CallOptions);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const call = fetchMock.mock.calls[0];
    expect(call).toBeDefined();
    if (!call) throw new Error("Expected Concentrate fetch call");
    const [url, init] = call;
    expect(String(url)).toBe(`${CONCENTRATE_BASE_URL}/responses`);
    expect(new Headers(init?.headers).get("authorization")).toBe(
      "Bearer sk-cn-test",
    );
    expect(JSON.parse(String(init?.body))).toMatchObject({
      model: "glm-5.3",
      store: false,
      reasoning: { effort: "high", summary: "auto" },
      input: [
        {
          role: "user",
          content: [{ type: "input_text", text: "Say ok" }],
        },
      ],
    });
  });

  it.each([
    "mimo-v2.6-pro",
    "kimi-k3",
    "qwen3.8-max",
    "qwen3.8-27b",
    "deepseek-v4-1-flash",
    "deepseek-v4-1-flash-1017",
    "deepseek-v4-pro-0813",
  ])("forces reasoning on the %s Responses request", async (slug) => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) =>
        completedResponse(),
    );
    const model = createConcentrateModel(`concentrate:${slug}`, {
      apiKey: "sk-cn-test",
      fetch: fetchMock,
    });

    await model.doGenerate({
      prompt: [{ role: "user", content: [{ type: "text", text: "Say ok" }] }],
      providerOptions: { openai: { reasoningEffort: "max" } },
    } satisfies LanguageModelV3CallOptions);

    const body = JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body));
    expect(body).toMatchObject({
      model: slug,
      store: false,
      reasoning: { effort: "max", summary: "auto" },
    });
  });

  it("fails before constructing a request when the key is missing", () => {
    expect(() =>
      createConcentrateModel("concentrate:glm-5.3", { apiKey: " " }),
    ).toThrow(/CONCENTRATE_API_KEY/);
  });

  it("rejects non-namespaced and empty model IDs", () => {
    expect(() =>
      createConcentrateModel("glm-5.3", { apiKey: "sk-cn-test" }),
    ).toThrow(/must start/);
    expect(() =>
      createConcentrateModel("concentrate:", { apiKey: "sk-cn-test" }),
    ).toThrow(/cannot be empty/);
  });
});

describe("createConcentrateFetch", () => {
  it("preserves complete context-overflow JSON when the error body never closes", async () => {
    vi.useFakeTimers();
    try {
      const data = { error: { message: "Maximum context length exceeded" } };
      const cancel = vi.fn();
      const response = new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(JSON.stringify(data)));
          },
          cancel,
        }),
        { status: 400 },
      );
      const fetchConcentrate = createConcentrateFetch(async () => response);
      const rejected = expect(
        fetchConcentrate(`${CONCENTRATE_BASE_URL}/responses`),
      ).rejects.toMatchObject({
        statusCode: 400,
        isRetryable: false,
        message: data.error.message,
        data,
        cause: { message: "Error response body read timed out" },
      });
      await vi.advanceTimersByTimeAsync(5_000);
      await rejected;
      expect(cancel).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    [400, false],
    [401, false],
    [402, false],
    [422, false],
    [424, true],
    [429, true],
    [500, true],
    [503, true],
    [504, true],
  ])("classifies HTTP %i retryable=%s", async (status, retryable) => {
    const fetchMock = vi.fn(
      async (_input: RequestInfo | URL, _init?: RequestInit) => {
        return new Response(
          JSON.stringify({
            error: "Upstream request failed",
            message: "Provider unavailable",
            model: "fireworks/glm-5.3",
          }),
          {
            status,
            headers: {
              "retry-after": "2",
              "x-request-id": "req_error",
            },
          },
        );
      },
    );
    const fetchConcentrate = createConcentrateFetch(fetchMock);

    try {
      await fetchConcentrate(`${CONCENTRATE_BASE_URL}/responses`, {
        method: "POST",
        body: '{"sensitive":"not retained on the error"}',
      });
      throw new Error("Expected Concentrate request to fail");
    } catch (error) {
      expect(APICallError.isInstance(error)).toBe(true);
      if (!APICallError.isInstance(error)) return;
      expect(error.message).toBe("Provider unavailable");
      expect(error.statusCode).toBe(status);
      expect(error.isRetryable).toBe(retryable);
      expect(error.responseHeaders?.["retry-after"]).toBe("2");
      expect(error.responseHeaders?.["x-request-id"]).toBe("req_error");
      expect(error.requestBodyValues).toBeUndefined();
    }
  });

  it("passes successful streaming responses through unchanged", async () => {
    const response = completedResponse();
    const fetchConcentrate = createConcentrateFetch(
      vi.fn(
        async (_input: RequestInfo | URL, _init?: RequestInit) => response,
      ) satisfies ConcentrateFetch,
    );

    await expect(
      fetchConcentrate(`${CONCENTRATE_BASE_URL}/responses`),
    ).resolves.toBe(response);
  });

  it("preserves HTTP status and cause when reading a non-2xx body stalls", async () => {
    const stall = Object.assign(
      new Error(
        "Inference response body stalled: no bytes for 240000ms (half-open stream)",
      ),
      { name: "InferenceBodyStallError" },
    );
    const stalledBody = new ReadableStream({
      start(controller) {
        controller.error(stall);
      },
    });
    const fetchMock: ConcentrateFetch = vi.fn(
      async () => new Response(stalledBody, { status: 401 }),
    );
    const fetchConcentrate = createConcentrateFetch(fetchMock);

    try {
      await fetchConcentrate(`${CONCENTRATE_BASE_URL}/responses`, {
        method: "POST",
      });
      throw new Error("Expected Concentrate request to fail");
    } catch (error) {
      expect(APICallError.isInstance(error)).toBe(true);
      if (!APICallError.isInstance(error)) return;
      expect(error.statusCode).toBe(401);
      expect(error.isRetryable).toBe(false);
      expect(error.cause).toBe(stall);
      expect(fetchMock).toHaveBeenCalledTimes(1);
    }
  });

  it("propagates caller abort when cancelled during non-2xx body read", async () => {
    const controller = new AbortController();
    const abortReason = new DOMException("caller cancelled", "AbortError");
    const pendingBody = new ReadableStream({
      start(streamController) {
        controller.signal.addEventListener("abort", () => {
          streamController.error(abortReason);
        });
      },
    });
    const fetchMock: ConcentrateFetch = vi.fn(
      async () => new Response(pendingBody, { status: 401 }),
    );
    const fetchConcentrate = createConcentrateFetch(fetchMock);

    const promise = fetchConcentrate(`${CONCENTRATE_BASE_URL}/responses`, {
      method: "POST",
      signal: controller.signal,
    });
    controller.abort(abortReason);

    await expect(promise).rejects.toBe(abortReason);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("cancels an unresponsive error body as soon as the caller aborts", async () => {
    const controller = new AbortController();
    const reason = new DOMException("caller cancelled", "AbortError");
    const cancel = vi.fn();
    const pendingBody = new ReadableStream<Uint8Array>({ cancel });
    const fetchConcentrate = createConcentrateFetch(
      async () => new Response(pendingBody, { status: 503 }),
    );
    const result = fetchConcentrate(`${CONCENTRATE_BASE_URL}/responses`, {
      signal: controller.signal,
    });
    const rejected = expect(result).rejects.toBe(reason);

    await vi.waitFor(() => expect(pendingBody.locked).toBe(true));
    controller.abort(reason);
    await rejected;
    expect(cancel).toHaveBeenCalledExactlyOnceWith(reason);
  });
});
