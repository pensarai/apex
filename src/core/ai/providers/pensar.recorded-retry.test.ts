import { streamText } from "ai";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { InferenceRecorder } from "../inference-attempt";
import { runWithInferenceRecorder } from "../inference-attempt";
import { withNativeRolloutEvidenceModel } from "../native-rollout-evidence/capture";
import { createPensarModel } from "./pensar";

function createSseResponse(text: string): Response {
  const sse = [
    `data: ${JSON.stringify({ type: "message_start", message: { usage: { input_tokens: 1, output_tokens: 0 } } })}`,
    `data: ${JSON.stringify({ type: "content_block_start", index: 0, content_block: { type: "text", text: "" } })}`,
    `data: ${JSON.stringify({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text } })}`,
    `data: ${JSON.stringify({ type: "content_block_stop", index: 0 })}`,
    `data: ${JSON.stringify({ type: "message_delta", delta: { stop_reason: "end_turn" }, usage: { output_tokens: 1 } })}`,
    `data: ${JSON.stringify({ type: "message_stop" })}`,
    "",
  ].join("\n\n");
  return new Response(sse, {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  });
}

function createBudgetedRecorder(maxAttempts: number) {
  let dispatches = 0;
  let settledAttempts = 0;
  const recorder: InferenceRecorder = {
    runId: "run-test",
    beforeDispatch: vi.fn(async () => {
      if (dispatches >= maxAttempts) {
        throw new Error(`attempt allowance exhausted (${maxAttempts})`);
      }
      dispatches += 1;
    }),
    beforeToolCall: vi.fn(async () => {}),
    settle: vi.fn(() => {
      settledAttempts += 1;
    }),
    retry: vi.fn(async () => {}),
    flush: vi.fn(async () => {}),
  };
  return {
    recorder,
    getDispatches: () => dispatches,
    getSettledAttempts: () => settledAttempts,
  };
}

describe("createPensarModel 401 refresh retry recording boundary", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("blocks the second gateway fetch when the recorder allowance is 1", async () => {
    const cancelFirstBody = vi.fn(async () => {});
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        headers: new Headers(),
        body: { cancel: cancelFirstBody },
        text: async () => JSON.stringify({ error: "token_expired" }),
      })
      .mockResolvedValueOnce(createSseResponse("should-not-run"));
    vi.stubGlobal("fetch", fetchMock);

    const refreshToken = vi.fn(async () => ({
      token: "fresh_token",
      type: "workos" as const,
    }));

    const baseModel = createPensarModel("claude-sonnet-4-5", {
      apiKey: "ignored",
      baseUrl: "https://gateway.example",
      workspaceId: "ws-1",
      getToken: async () => ({ token: "stale_token", type: "workos" }),
      refreshToken,
    });

    const { recorder, getDispatches } = createBudgetedRecorder(1);
    let streamError: unknown;

    await runWithInferenceRecorder(recorder, async () => {
      const wrappedModel = withNativeRolloutEvidenceModel(baseModel, {
        requestedModelId: "pensar:claude-sonnet-4-5",
        operationKind: "agent.stream",
      });

      const result = streamText({
        model: wrappedModel,
        prompt: "hello",
        maxRetries: 2,
        onError: ({ error }) => {
          streamError = error;
        },
      });

      await expect(result.text).rejects.toThrow();
    });

    expect(String(streamError)).toContain("attempt allowance exhausted (1)");
    expect(getDispatches()).toBe(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(refreshToken).toHaveBeenCalledTimes(1);
    expect(cancelFirstBody).toHaveBeenCalledTimes(1);
  });

  it("records both dispatch attempts when the recorder allowance is 2", async () => {
    const cancelFirstBody = vi.fn(async () => {});
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        headers: new Headers(),
        body: { cancel: cancelFirstBody },
        text: async () => JSON.stringify({ error: "token_expired" }),
      })
      .mockResolvedValueOnce(createSseResponse("recovered"));
    vi.stubGlobal("fetch", fetchMock);

    const refreshToken = vi.fn(async () => ({
      token: "fresh_token",
      type: "workos" as const,
    }));

    const baseModel = createPensarModel("claude-sonnet-4-5", {
      apiKey: "ignored",
      baseUrl: "https://gateway.example",
      workspaceId: "ws-1",
      getToken: async () => ({ token: "stale_token", type: "workos" }),
      refreshToken,
    });

    const { recorder, getDispatches, getSettledAttempts } =
      createBudgetedRecorder(2);

    await runWithInferenceRecorder(recorder, async () => {
      const wrappedModel = withNativeRolloutEvidenceModel(baseModel, {
        requestedModelId: "pensar:claude-sonnet-4-5",
        operationKind: "agent.stream",
      });

      const result = streamText({
        model: wrappedModel,
        prompt: "hello",
        maxRetries: 2,
      });

      await expect(result.text).resolves.toBe("recovered");
    });

    expect(getDispatches()).toBe(2);
    expect(getSettledAttempts()).toBe(2);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(refreshToken).toHaveBeenCalledTimes(1);
    expect(cancelFirstBody).toHaveBeenCalledTimes(1);

    const firstAuth = (
      fetchMock.mock.calls[0]?.[1] as { headers: Record<string, string> }
    ).headers.Authorization;
    const secondAuth = (
      fetchMock.mock.calls[1]?.[1] as { headers: Record<string, string> }
    ).headers.Authorization;
    expect(firstAuth).toBe("Bearer stale_token");
    expect(secondAuth).toBe("Bearer fresh_token");
  });
});
