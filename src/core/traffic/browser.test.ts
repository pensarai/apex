import { EventEmitter } from "node:events";
import { createRequire } from "node:module";
import { describe, expect, it, vi } from "vitest";
import { createBrowserCapture } from "./browser";

describe("pinned MCP observer contract", () => {
  it("exports the default hook and captures through its private channel without page instrumentation", async () => {
    const capture = vi.fn(async () => ({ state: "retained", id: "fixture" }));
    const runtime = await createBrowserCapture({ capture });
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
      context.emit("requestfinished", {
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
      });
      await Promise.allSettled([...(context.__apexTraffic?.pending ?? [])]);
      expect(capture).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          source: "browser",
          requestBody: "",
          responseBody: "ok",
          responseBodyState: "complete",
        }),
      );
    } finally {
      await runtime.close();
    }
  });
});
