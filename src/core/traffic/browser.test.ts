import { EventEmitter } from "node:events";
import { createRequire } from "node:module";
import { describe, expect, it, vi } from "vitest";
import { createBrowserCapture } from "./browser";

describe("pinned MCP observer contract", () => {
  it("exports the default hook and captures through its private channel without page instrumentation", async () => {
    const capture = vi.fn(async () => ({ state: "retained", id: "fixture" }));
    const onGap = vi.fn();
    const runtime = await createBrowserCapture({ capture, onGap });
    const context = new EventEmitter() as EventEmitter & {
      __apexTraffic?: { pending: Set<Promise<unknown>> };
    };
    try {
      const require = createRequire(import.meta.url);
      const hook = require(runtime.path) as {
        default: (input: {
          page: { context: () => typeof context };
        }) => Promise<void>;
      };
      await hook.default({ page: { context: () => context } });
      await hook.default({ page: { context: () => context } });
      expect(context.listenerCount("requestfinished")).toBe(1);
      const request = {
        headersArray: async () => [],
        response: async () => ({
          headersArray: async () => [
            { name: "content-length", value: "2" },
            { name: "content-type", value: "text/plain" },
          ],
          body: async () => Buffer.from("ok"),
          status: () => 200,
        }),
        postData: () => null,
        url: () => "https://example.test/api",
        method: () => "GET",
        resourceType: () => "fetch",
      };
      context.emit("requestfinished", request);
      await Promise.allSettled([...(context.__apexTraffic?.pending ?? [])]);
      expect(capture).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          source: "browser",
          requestBody: "",
          responseBody: "ok",
          responseBodyState: "complete",
        }),
      );
      capture.mockResolvedValueOnce({ state: "degraded", id: "fixture" });
      context.emit("requestfinished", request);
      await Promise.allSettled([...(context.__apexTraffic?.pending ?? [])]);
      expect(onGap).toHaveBeenCalledOnce();
      onGap.mockClear();
      for (let i = 0; i < 10; i++) context.emit("requestfinished", request);
      await Promise.allSettled([...(context.__apexTraffic?.pending ?? [])]);
      await vi.waitFor(() => expect(onGap).toHaveBeenCalled());
      expect(capture).toHaveBeenCalledTimes(6);
    } finally {
      await runtime.close();
    }
  });
});
