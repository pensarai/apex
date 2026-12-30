import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { extractTaskSummaryFromMessages } from "../ai/contextManagement";
import {
  createLocalTaskStore,
  type SharedTask,
  summarizeTasks,
  type TaskStore,
} from "../tasks";
import { createTask } from "./createTask";
import { listTasksTool } from "./listTasks";
import type { ToolContext } from "./types";
import { updateTask } from "./updateTask";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});
function context(taskStore?: TaskStore): ToolContext {
  const root = mkdtempSync(join(tmpdir(), "apex-shared-tasks-"));
  roots.push(root);
  return {
    session: { id: "worker-one" },
    tasksDir: join(root, "tasks"),
    taskStore,
  } as ToolContext;
}
const task: SharedTask = {
  id: 1,
  subject: "Review documentation",
  description: "Verify the setup guide",
  status: "blocked",
  ownerId: "worker-one",
  revision: 2,
  observation: "Waiting for reviewer",
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
};
function store(): TaskStore {
  return {
    create: vi.fn(async () => task),
    update: vi.fn(async () => task),
    list: vi.fn(async () => ({
      tasks: [task],
      summary: summarizeTasks([task]),
      nextCursor: null,
    })),
  };
}
async function execute(
  tool: { execute?: unknown },
  input: unknown,
): Promise<Record<string, unknown>> {
  return (
    tool.execute as (
      input: unknown,
      options: unknown,
    ) => Promise<Record<string, unknown>>
  )(input, { toolCallId: "test", messages: [] });
}

describe("shared task tools", () => {
  it("uses host storage without writing local tasks and exposes ownership", async () => {
    const backend = store();
    const ctx = context(backend);
    const result = await execute(createTask(ctx), {
      subject: task.subject,
      description: task.description,
      ownerId: "worker-one",
    });
    expect(backend.create).toHaveBeenCalledWith(
      {
        subject: task.subject,
        description: task.description,
        ownerId: "worker-one",
      },
      "test",
    );
    expect(result).toMatchObject({
      success: true,
      task: {
        ownerId: "worker-one",
        revision: 2,
        description: task.description,
        observation: task.observation,
      },
    });
    expect(existsSync(ctx.tasksDir!)).toBe(false);
  });
  it("requires expectedRevision in the shared update schema", () => {
    const backend = store();
    const t = updateTask(context(backend));
    const schema = t.inputSchema as {
      safeParse: (v: unknown) => { success: boolean };
    };
    expect(schema.safeParse({ taskId: 1, status: "completed" }).success).toBe(
      false,
    );
    expect(
      schema.safeParse({
        taskId: 1,
        status: "completed",
        expectedRevision: 1,
      }).success,
    ).toBe(true);
  });
  it("uses canonical TaskStore.sessionId in tool descriptions and omits raw slug when null", () => {
    const canonical = { ...store(), sessionId: "ses_canonical" };
    const deferred = { ...store(), sessionId: null };
    const ctxCanonical = { ...context(canonical), subagentId: "pentest-1" };
    const ctxDeferred = { ...context(deferred), subagentId: "pentest-1" };

    expect(createTask(ctxCanonical).description).toContain(
      "Your session ID is ses_canonical.",
    );
    expect(updateTask(ctxCanonical).description).toContain(
      "Your session ID is ses_canonical.",
    );
    expect(createTask(ctxDeferred).description).not.toContain("pentest-1");
    expect(updateTask(ctxDeferred).description).not.toContain("pentest-1");
  });
  it("preserves blocked task counts during compaction summary extraction", () => {
    const summary = extractTaskSummaryFromMessages([
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: "tc1",
            toolName: "list_tasks",
            output: {
              type: "json",
              value: {
                success: true,
                summary: {
                  total: 5,
                  completed: 1,
                  failed: 1,
                  pending: 1,
                  in_progress: 1,
                  blocked: 1,
                },
              },
            },
          },
        ],
      },
    ]);
    expect(summary).toBe(
      "Tasks: 5 total (1 completed, 1 failed, 1 pending, 1 in progress, 1 blocked)",
    );
  });
  it("forwards ownership and revisions and surfaces a storage conflict without local fallback", async () => {
    const backend = store();
    vi.mocked(backend.update).mockRejectedValue(
      new Error("Task revision conflict. Read the task again."),
    );
    const ctx = context(backend);
    const result = await execute(updateTask(ctx), {
      taskId: 1,
      status: "in_progress",
      expectedRevision: 2,
      ownerId: "worker-two",
      observation: "Resuming review",
    });
    expect(backend.update).toHaveBeenCalledWith(
      1,
      {
        status: "in_progress",
        expectedRevision: 2,
        ownerId: "worker-two",
        observation: "Resuming review",
        result: undefined,
      },
      "test",
    );
    expect(result).toEqual({
      success: false,
      error: "Task revision conflict. Read the task again.",
    });
    expect(existsSync(ctx.tasksDir!)).toBe(false);
  });
  it("allows an ownership-only update using a revision and exposes the resulting state", async () => {
    const backend = store();
    vi.mocked(backend.update).mockResolvedValue({
      ...task,
      ownerId: null,
      revision: 3,
    });
    const result = await execute(updateTask(context(backend)), {
      taskId: 1,
      expectedRevision: 2,
      ownerId: null,
    });
    expect(backend.update).toHaveBeenCalledWith(
      1,
      {
        status: undefined,
        result: undefined,
        observation: undefined,
        expectedRevision: 2,
        ownerId: null,
      },
      "test",
    );
    expect(result).toMatchObject({
      success: true,
      task: {
        ownerId: null,
        revision: 3,
        observation: task.observation,
        description: task.description,
      },
    });
  });
  it("forwards a bounded shared query and preserves the host summary and cursor", async () => {
    const backend = store();
    const summary = {
      total: 9,
      pending: 2,
      in_progress: 1,
      completed: 3,
      failed: 1,
      blocked: 2,
    };
    vi.mocked(backend.list).mockResolvedValue({
      tasks: [{ ...task, id: 17, ownerId: "ses_worker_one" }],
      summary,
      nextCursor: 17,
    });
    const ctx = context(backend);
    ctx.tasksDir = undefined;
    const options = {
      status: "blocked",
      ownerId: "worker-one",
      afterId: 10,
      limit: 1,
    };
    const result = await execute(listTasksTool(ctx), options);
    expect(result).toMatchObject({
      success: true,
      tasks: [
        {
          id: 17,
          ownerId: "ses_worker_one",
          revision: 2,
          observation: task.observation,
          description: task.description,
        },
      ],
      summary,
      nextCursor: 17,
    });
    expect(backend.list).toHaveBeenCalledExactlyOnceWith(options);
  });
  it("passes the next cursor and unassigned-owner filter without fetching other pages", async () => {
    const backend = store();
    vi.mocked(backend.list).mockResolvedValue({
      tasks: [{ ...task, id: 31, ownerId: null }],
      summary: summarizeTasks([task]),
      nextCursor: null,
    });
    const result = await execute(listTasksTool(context(backend)), {
      ownerId: null,
      afterId: 17,
    });
    expect(result).toMatchObject({
      success: true,
      tasks: [{ id: 31, ownerId: null }],
      nextCursor: null,
    });
    expect(backend.list).toHaveBeenCalledExactlyOnceWith({
      ownerId: null,
      afterId: 17,
    });
  });
  it("preserves local create, update and list without a shared store or revision", async () => {
    const ctx = context();
    expect(
      await execute(createTask(ctx), {
        subject: task.subject,
        description: task.description,
      }),
    ).toMatchObject({ success: true, task: { id: 1, status: "pending" } });
    expect(
      await execute(updateTask(ctx), {
        taskId: 1,
        status: "completed",
        result: "Reviewed",
      }),
    ).toMatchObject({ success: true, task: { status: "completed" } });
    const listed = await execute(listTasksTool(ctx), {});
    expect(listed).toMatchObject({
      success: true,
      summary: { total: 1, completed: 1 },
    });
    expect(listed).not.toHaveProperty("nextCursor");
    expect(existsSync(join(ctx.tasksDir!, "1.json"))).toBe(true);
  });

  it("coordinates lead and workers through createLocalTaskStore on shared disk", async () => {
    const root = mkdtempSync(join(tmpdir(), "apex-local-shared-tasks-"));
    roots.push(root);
    const tasksDir = join(root, "tasks");
    const factory = createLocalTaskStore(tasksDir, "lead-1");
    const lead = factory("lead-1");
    const workerA = factory("worker-a");
    const workerB = factory("worker-b");

    const created = await lead.create(
      {
        subject: "Test authz on /api/users",
        description: "Verify IDOR protection across tenants",
      },
      "req-1",
    );
    expect(created).toMatchObject({ id: 1, ownerId: null, revision: 1 });
    // Retry deduplicates without creating a second task.
    expect(
      await lead.create(
        {
          subject: "Test authz on /api/users",
          description: "Verify IDOR protection across tenants",
        },
        "req-1",
      ),
    ).toMatchObject({ id: 1, revision: 1 });

    // Worker A claims the unowned task and updates it.
    const claimed = await workerA.update(
      1,
      { ownerId: "worker-a", status: "in_progress", expectedRevision: 1 },
      "req-2",
    );
    expect(claimed).toMatchObject({
      id: 1,
      ownerId: "worker-a",
      status: "in_progress",
      revision: 2,
    });

    // Worker B cannot overwrite Worker A's task or use a stale revision.
    await expect(
      workerB.update(1, { status: "completed", expectedRevision: 1 }, "req-3"),
    ).rejects.toThrow("Task changed since it was read");
    await expect(
      workerB.update(1, { status: "completed", expectedRevision: 2 }, "req-4"),
    ).rejects.toThrow("Claim an unowned task before updating it");

    // Worker A can add a follow-up lead and both see the shared summary.
    const followUp = await workerA.create(
      {
        subject: "Check /api/admin fallback",
        description: "Follow-up endpoint discovered during testing",
      },
      "req-5",
    );
    expect(followUp.id).toBe(2);

    const page1 = await lead.list({ limit: 1 });
    expect(page1.tasks.map((t) => t.id)).toEqual([1]);
    expect(page1.nextCursor).toBe(1);
    expect(page1.summary).toMatchObject({
      total: 2,
      pending: 1,
      in_progress: 1,
    });

    const page2 = await workerB.list({ afterId: 1, ownerId: null });
    expect(page2.tasks.map((t) => t.id)).toEqual([2]);
    expect(page2.nextCursor).toBeNull();
  });
  it("lets the agent that created a task take it back from a worker that exited", async () => {
    const root = mkdtempSync(join(tmpdir(), "apex-local-shared-tasks-"));
    roots.push(root);
    const factory = createLocalTaskStore(join(root, "tasks"), "root-1");
    const lead = factory("lead-1");
    const worker = factory("worker-a");
    const replacement = factory("worker-b");

    await lead.create(
      { subject: "Test authz", description: "Check tenant isolation" },
      "req-1",
    );
    await worker.update(
      1,
      { ownerId: "worker-a", status: "in_progress", expectedRevision: 1 },
      "req-2",
    );

    // The worker exits; a sibling still cannot take its task.
    await expect(
      replacement.update(
        1,
        { ownerId: "worker-b", expectedRevision: 2 },
        "req-3",
      ),
    ).rejects.toThrow("Claim an unowned task before updating it");

    // The lead that created it can hand the work on, though it is not the root.
    expect(
      await lead.update(
        1,
        { ownerId: "worker-b", status: "pending", expectedRevision: 2 },
        "req-4",
      ),
    ).toMatchObject({ ownerId: "worker-b", status: "pending", revision: 3 });
  });
  it("tells the parent when a worker marks a task blocked", async () => {
    const send = vi.fn(async () => ({ messageId: "m1" }));
    const ctx = {
      ...context(store()),
      backends: { sessions: { send } },
    } as unknown as ToolContext;
    const result = await execute(updateTask(ctx), {
      taskId: 1,
      status: "blocked",
      expectedRevision: 1,
    });
    expect(send).toHaveBeenCalledWith(
      { sessionId: "parent" },
      "Task #1 (Review documentation) is blocked: Waiting for reviewer",
    );
    expect(result.parentNotified).toBe(true);
  });
  it("sends the parent the reason given in the blocking update, not an earlier note", async () => {
    const send = vi.fn(async () => ({ messageId: "m1" }));
    const saved = { ...task, observation: "Checking references" };
    const ctx = {
      ...context({
        ...store(),
        update: vi.fn(async () => ({
          ...saved,
          result: "Need the source document",
        })),
      }),
      backends: { sessions: { send } },
    } as unknown as ToolContext;
    await execute(updateTask(ctx), {
      taskId: 1,
      status: "blocked",
      result: "Need the source document",
      expectedRevision: 1,
    });
    expect(send).toHaveBeenCalledWith(
      { sessionId: "parent" },
      "Task #1 (Review documentation) is blocked: Need the source document",
    );
  });
  it("tells no one for other statuses, for a delegating agent, or when the send is refused", async () => {
    const send = vi.fn(async () => ({ refused: "no parent" }));
    const backends = { sessions: { send } };
    const worker = { ...context(store()), backends } as unknown as ToolContext;
    const completed = await execute(updateTask(worker), {
      taskId: 1,
      status: "completed",
      expectedRevision: 1,
    });
    expect(send).not.toHaveBeenCalled();
    expect(completed.parentNotified).toBeUndefined();

    const lead = {
      ...context(store()),
      backends,
      spawnableAgents: [{ name: "worker" }],
    } as unknown as ToolContext;
    const input = { taskId: 1, status: "blocked", expectedRevision: 1 };
    expect((await execute(updateTask(lead), input)).parentNotified).toBe(false);
    expect(send).not.toHaveBeenCalled();

    const refused = await execute(updateTask(worker), input);
    expect(send).toHaveBeenCalledTimes(1);
    expect(refused.success).toBe(true);
    expect(refused.parentNotified).toBe(false);
  });
});
