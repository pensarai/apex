import type { LanguageModelV3CallOptions } from "@ai-sdk/provider";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createPensarModel } from "./pensar";

function makeCallOptions(): LanguageModelV3CallOptions {
  return {
    prompt: [
      {
        role: "user",
        content: [{ type: "text", text: "hello" }],
      },
    ],
  };
}

function makeEmptySseResponse(): Response {
  const stream = new ReadableStream({
    start(controller) {
      controller.close();
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "content-type": "text/event-stream" },
  });
}

describe("createPensarModel lazy signing key resolution", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("resolves signing key via getSigningKey, signs requests, and caches it across calls", async () => {
    const capturedHeaders: Record<string, string>[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      capturedHeaders.push(
        (init?.headers as Record<string, string> | undefined) ?? {},
      );
      return makeEmptySseResponse();
    });

    const getSigningKey = vi.fn(async () => "lazy-signing-key");
    const model = createPensarModel("openai.gpt-5.5", {
      apiKey: "sk-test-key",
      baseUrl: "https://staging-gateway.pensar.dev",
      getSigningKey,
    });

    await model.doStream(makeCallOptions());
    await model.doStream(makeCallOptions());

    expect(getSigningKey).toHaveBeenCalledTimes(1);
    expect(capturedHeaders).toHaveLength(2);
    for (const headers of capturedHeaders) {
      expect(headers["X-Pensar-Signature"]).toBeTruthy();
      expect(headers["X-Pensar-Timestamp"]).toBeTruthy();
      expect(headers["X-Pensar-Nonce"]).toBeTruthy();
    }
  });

  it("deduplicates concurrent getSigningKey calls", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      makeEmptySseResponse(),
    );

    let resolveKey!: (value: string) => void;
    const keyPromise = new Promise<string>((resolve) => {
      resolveKey = resolve;
    });
    const getSigningKey = vi.fn(() => keyPromise);

    const model = createPensarModel("openai.gpt-5.5", {
      apiKey: "sk-test-key",
      baseUrl: "https://staging-gateway.pensar.dev",
      getSigningKey,
    });

    const p1 = model.doStream(makeCallOptions());
    const p2 = model.doStream(makeCallOptions());
    resolveKey("shared-signing-key");
    await Promise.all([p1, p2]);

    expect(getSigningKey).toHaveBeenCalledTimes(1);
  });
});
