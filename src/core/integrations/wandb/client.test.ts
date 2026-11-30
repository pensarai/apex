import { describe, expect, it, vi } from "vitest";

const weave = vi.hoisted(() => ({
  login: vi.fn(async () => {}),
  init: vi.fn(async () => ({})),
  op: vi.fn((fn: (...args: unknown[]) => unknown) => fn),
  flush: vi.fn(async () => {}),
}));
vi.mock("weave", () => weave);

import { createWeaveTracer, FLUSH_TIMEOUT_MS } from "./client";

describe("createWeaveTracer", () => {
  it("flushes pending weave calls on finish", async () => {
    const tracer = await createWeaveTracer({
      apiKey: "key",
      entity: "entity",
      project: "project",
    });
    expect(tracer).not.toBeNull();
    expect(weave.init).toHaveBeenCalledWith("entity/project");

    await tracer?.finish();
    expect(weave.flush).toHaveBeenCalledOnce();
  });

  it("stops waiting for a flush that is still retrying", async () => {
    vi.useFakeTimers();
    try {
      weave.flush.mockReturnValueOnce(new Promise<void>(() => {}));
      const tracer = await createWeaveTracer({
        apiKey: "key",
        entity: "entity",
        project: "project",
      });
      let finished = false;
      const done = tracer?.finish().then(() => {
        finished = true;
      });
      await vi.advanceTimersByTimeAsync(FLUSH_TIMEOUT_MS - 1);
      expect(finished).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      await done;
      expect(finished).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
