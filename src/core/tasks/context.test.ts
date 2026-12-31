import { describe, expect, it, vi } from "vitest";
import { getTaskStore, summarizeTasks, type TaskStore, withTaskStore } from ".";

function store(): TaskStore {
  return {
    create: vi.fn(),
    update: vi.fn(),
    list: vi.fn(async () => ({
      tasks: [],
      summary: summarizeTasks([]),
      nextCursor: null,
    })),
  };
}

describe("task store host context", () => {
  it("isolates concurrent hosts and restores the outer store after a failed nested run", async () => {
    const first = store();
    const second = store();
    let release!: () => void;
    const blocked = new Promise<void>((resolve) => {
      release = resolve;
    });
    const pending = withTaskStore(
      () => first,
      async () => {
        await blocked;
        expect(getTaskStore("agent-one")).toBe(first);
        await expect(
          withTaskStore(
            () => second,
            async () => {
              throw new Error("stop");
            },
          ),
        ).rejects.toThrow("stop");
        expect(getTaskStore("agent-one")).toBe(first);
      },
    );
    await withTaskStore(
      () => second,
      async () => {
        expect(getTaskStore("agent-two")).toBe(second);
        release();
        await pending;
        expect(getTaskStore("agent-two")).toBe(second);
      },
    );
    expect(getTaskStore("outside")).toBeUndefined();
  });
});
