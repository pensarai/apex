import { describe, expect, it, vi } from "vitest";
import {
  type Memory,
  type MemoryBackend,
  type MemorySummary,
  withMemoryBackend,
} from "../memory";
import { type AddMemoryResult, addMemory } from "./addMemory";
import { type GetMemoryResult, getMemory } from "./getMemory";
import { type ListMemoriesResult, listMemories } from "./listMemories";
import type { ToolContext } from "./types";

const ctx = { session: { id: "synthetic" } } as ToolContext;
const options = {
  context: {},
  toolCallId: "synthetic-call",
  messages: [],
};
const list = listMemories(ctx).execute;
const get = getMemory(ctx).execute;
if (!list || !get) throw new Error("Memory tools must be executable");

describe("list_memories pagination", () => {
  it("continues from the first unreturned summary when the character budget fills", async () => {
    const summaries: MemorySummary[] = Array.from({ length: 30 }, (_, i) => ({
      id: `large-${i}`,
      category: "general",
      title: "t".repeat(300),
      tags: Array.from({ length: 8 }, () => "tag".repeat(40)),
      createdAt: new Date(Date.UTC(2026, 0, 1) - i * 1_000).toISOString(),
    }));
    const backend: MemoryBackend = {
      add: vi.fn(async () => {
        throw new Error("unexpected add");
      }),
      list: vi.fn(async () => summaries),
      get: vi.fn(async () => null),
    };
    await withMemoryBackend(backend, async () => {
      const first = (await list(
        { toolCallDescription: "List large synthetic memories" },
        options,
      )) as ListMemoriesResult;
      expect(first.memories.length).toBeLessThan(20);
      expect(JSON.stringify(first).length).toBeLessThan(12_500);
      expect(first.nextCursor).toEqual({
        id: first.memories.at(-1)?.id,
        category: first.memories.at(-1)?.category,
        createdAt: first.memories.at(-1)?.createdAt,
      });
      const second = (await list(
        {
          cursor: first.nextCursor ?? undefined,
          toolCallDescription: "Continue large synthetic memories",
        },
        options,
      )) as ListMemoriesResult;
      expect(second.memories[0]?.id).toBe(summaries[first.memories.length]?.id);
    });
  });

  it("continues past the last returned memory when a newer one is added", async () => {
    const original: MemorySummary[] = Array.from({ length: 30 }, (_, i) => ({
      id: `memory-${i}`,
      category: "general",
      title: `Memory ${i}`,
      tags: [],
      createdAt: new Date(Date.UTC(2026, 0, 1) - i * 1_000).toISOString(),
    }));
    let summaries = original;
    const backend: MemoryBackend = {
      add: vi.fn(async () => {
        throw new Error("unexpected add");
      }),
      list: vi.fn(async () => summaries),
      get: vi.fn(async () => null),
    };
    await withMemoryBackend(backend, async () => {
      const first = (await list(
        { toolCallDescription: "List first memory page" },
        options,
      )) as ListMemoriesResult;
      summaries = [
        {
          ...original[0],
          id: "memory-new",
          createdAt: new Date(Date.UTC(2026, 0, 2)).toISOString(),
        },
        ...original,
      ];
      const second = (await list(
        {
          cursor: first.nextCursor ?? undefined,
          toolCallDescription: "Continue after an insertion",
        },
        options,
      )) as ListMemoriesResult;

      expect(first.memories.map((memory) => memory.id)).toEqual(
        original.slice(0, 20).map((memory) => memory.id),
      );
      expect(second.memories.map((memory) => memory.id)).toEqual(
        original.slice(20).map((memory) => memory.id),
      );
      expect(second.count).toBe(31);
      expect(second.nextCursor).toBeNull();
    });
  });

  it("uses stable tie ordering when the cursor memory is deleted", async () => {
    const original: MemorySummary[] = Array.from({ length: 25 }, (_, i) => ({
      id: `memory-${i.toString().padStart(2, "0")}`,
      category: "general",
      title: `Memory ${i}`,
      tags: [],
      createdAt: "2026-01-01T00:00:00.000Z",
    }));
    let summaries = [...original].reverse();
    const backend: MemoryBackend = {
      add: vi.fn(async () => {
        throw new Error("unexpected add");
      }),
      list: vi.fn(async () => summaries),
      get: vi.fn(async () => null),
    };
    await withMemoryBackend(backend, async () => {
      const first = (await list(
        { toolCallDescription: "List tied memories" },
        options,
      )) as ListMemoriesResult;
      expect(first.memories.map((memory) => memory.id)).toEqual(
        original.slice(0, 20).map((memory) => memory.id),
      );
      summaries = summaries.filter(
        (memory) => memory.id !== first.nextCursor?.id,
      );
      const second = (await list(
        {
          cursor: first.nextCursor ?? undefined,
          toolCallDescription: "Continue after anchor deletion",
        },
        options,
      )) as ListMemoriesResult;
      expect(second.memories.map((memory) => memory.id)).toEqual(
        original.slice(20).map((memory) => memory.id),
      );
      expect(second.nextCursor).toBeNull();
    });
  });

  it("bounds each result while keeping every older memory discoverable", async () => {
    const summaries: MemorySummary[] = Array.from({ length: 200 }, (_, i) => ({
      id: `memory-${i}`,
      category: "general",
      title: `Memory ${i} ${"x".repeat(480)}`,
      tags: ["synthetic", "history"],
      createdAt: new Date(Date.UTC(2026, 0, 1) - i * 1_000).toISOString(),
    }));
    const backend: MemoryBackend = {
      add: vi.fn(async () => {
        throw new Error("unexpected add");
      }),
      list: vi.fn(async () =>
        summaries.map((summary, index) =>
          index === 0 ? { ...summary, content: "full-body-marker" } : summary,
        ),
      ),
      get: vi.fn(async (_category, id) => {
        const summary = summaries.find((item) => item.id === id);
        return summary
          ? ({
              ...summary,
              content: `Full ${id}`,
              updatedAt: summary.createdAt,
            } satisfies Memory)
          : null;
      }),
    };

    await withMemoryBackend(backend, async () => {
      const allIds: string[] = [];
      let cursor: ListMemoriesResult["nextCursor"] = null;
      let firstResultChars = 0;
      let pages = 0;
      for (;;) {
        const result = (await list(
          {
            cursor: cursor ?? undefined,
            toolCallDescription: "List synthetic memories",
          },
          options,
        )) as ListMemoriesResult;
        expect(result.success).toBe(true);
        expect(result.count).toBe(200);
        expect(result.memories.length).toBeGreaterThan(0);
        expect(result.memories.length).toBeLessThanOrEqual(20);
        expect(JSON.stringify(result).length).toBeLessThan(12_500);
        if (pages === 0) {
          firstResultChars = JSON.stringify(result).length;
          expect(JSON.stringify(result)).not.toContain("full-body-marker");
          expect(result.memories[0]?.truncated).toBe(true);
          expect(result.memories[0]?.title.length).toBe(160);
        }
        allIds.push(...result.memories.map((memory) => memory.id));
        pages++;
        if (result.nextCursor === null) break;
        expect(result.nextCursor.id).toBe(result.memories.at(-1)?.id);
        cursor = result.nextCursor;
      }

      expect(allIds).toEqual(summaries.map((memory) => memory.id));
      const oldest = (await get(
        {
          category: "general",
          id: allIds.at(-1) ?? "",
          toolCallDescription: "Read oldest synthetic memory",
        },
        options,
      )) as GetMemoryResult;
      expect(oldest.memory?.content).toBe("Full memory-199");
      if (process.env.APEX_CONTEXT_BENCH === "1") {
        const previousChars = JSON.stringify({
          success: true,
          error: "",
          memories: summaries,
          count: summaries.length,
        }).length;
        console.log(
          "MEMORY_LIST_BENCH",
          JSON.stringify({ previousChars, firstResultChars, pages }),
        );
      }
    });
  });
});

describe("sandboxed memory tools", () => {
  it("omits host ~/.pensar/memories path from add_memory description and returns no filesystem paths", async () => {
    const sandboxCtx = {
      session: { id: "synthetic", rootPath: "/root/.pensar/executions/ses_1" },
      backends: { sandboxed: true },
    } as ToolContext;
    const addTool = addMemory(sandboxCtx);
    expect(addTool.description).not.toContain(".pensar/memories");

    const stored: Memory = {
      id: "jwt-note-1",
      category: "app",
      title: "JWT secret reuse",
      content: "Tokens use HS256.",
      tags: ["auth"],
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
    };
    const backend: MemoryBackend = {
      add: vi.fn(async () => stored),
      list: vi.fn(async () => [
        {
          id: stored.id,
          category: stored.category,
          title: stored.title,
          tags: stored.tags,
          createdAt: stored.createdAt,
        },
      ]),
      get: vi.fn(async () => stored),
    };

    await withMemoryBackend(backend, async () => {
      const added = (await addTool.execute?.(
        {
          title: stored.title,
          content: stored.content,
          category: stored.category,
          tags: stored.tags,
          toolCallDescription: "Add memory",
        },
        options,
      )) as AddMemoryResult;
      const listed = (await listMemories(sandboxCtx).execute?.(
        { toolCallDescription: "List memories" },
        options,
      )) as ListMemoriesResult;
      const fetched = (await getMemory(sandboxCtx).execute?.(
        {
          category: stored.category,
          id: stored.id,
          toolCallDescription: "Get memory",
        },
        options,
      )) as GetMemoryResult;

      for (const res of [added, listed, fetched]) {
        expect(JSON.stringify(res)).not.toContain("/root/.pensar");
        expect(JSON.stringify(res)).not.toContain("~/.pensar");
      }
    });
  });
});
