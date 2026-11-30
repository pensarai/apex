import { describe, expect, it, vi } from "vitest";

const weave = vi.hoisted(() => ({
  login: vi.fn(async () => {}),
  init: vi.fn(async () => ({})),
  op: vi.fn((fn: (...args: unknown[]) => unknown) => fn),
  flush: vi.fn(async () => {}),
}));
vi.mock("weave", () => weave);

import { createWeaveTracer } from "./client";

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

  it("waits for the whole flush, however long weave retries", async () => {
    let release = () => {};
    weave.flush.mockReturnValueOnce(
      new Promise<void>((resolve) => {
        release = resolve;
      }),
    );
    const tracer = await createWeaveTracer({
      apiKey: "key",
      entity: "entity",
      project: "project",
    });
    let finished = false;
    const done = tracer?.finish().then(() => {
      finished = true;
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(finished).toBe(false);
    release();
    await done;
    expect(finished).toBe(true);
  });
});
