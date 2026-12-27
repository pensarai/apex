/** Local task files and the host contract for shared task storage. */

import { AsyncLocalStorage } from "node:async_hooks";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface Task {
  id: number;
  ownerId?: string | null;
  revision?: number;
  /** Short subject: "Test /api/users id param for UNION-based SQLi" */
  subject: string;
  /** Detailed test plan */
  description: string;
  /** Current status */
  status: TaskStatus;
  /** Links back to the SwarmTarget objective this task addresses */
  objective: string;
  /** Specific attack technique: "UNION-based SQL injection", "reflected XSS" */
  technique: string;
  /** Outcome description on completion/failure */
  result?: string;
  /** Intermediate observations or notes */
  observation?: string;
  /** Arbitrary extensible metadata */
  metadata?: Record<string, unknown>;
  /** ISO 8601 creation timestamp */
  createdAt: string;
  /** ISO 8601 last update timestamp */
  updatedAt: string;
}

export type TaskStatus =
  | "pending"
  | "in_progress"
  | "completed"
  | "failed"
  | "blocked";

export interface CreateTaskInput {
  ownerId?: string | null;
  subject: string;
  description: string;
  objective: string;
  technique: string;
  metadata?: Record<string, unknown>;
}

export interface UpdateTaskInput {
  expectedRevision?: number;
  ownerId?: string | null;
  status?: TaskStatus;
  result?: string;
  observation?: string;
  metadata?: Record<string, unknown>;
}

export interface SharedTask extends Task {
  ownerId: string | null;
  revision: number;
}

export interface TaskListOptions {
  status?: TaskStatus;
  ownerId?: string | null;
  afterId?: number;
  limit?: number;
}

export interface TaskSummary {
  total: number;
  pending: number;
  in_progress: number;
  completed: number;
  failed: number;
  blocked: number;
}

export interface TaskPage {
  tasks: SharedTask[];
  /** Counts all authorized tasks in the run, before filters and pagination. */
  summary: TaskSummary;
  nextCursor: number | null;
}

/** A host binds each store to the calling session and enforces ownership and revisions. */
export interface TaskStore {
  /** Canonical session ID when known synchronously; null when deferred to async resolution. */
  readonly sessionId?: string | null;
  create(input: CreateTaskInput, requestId: string): Promise<SharedTask>;
  update(
    id: number,
    input: UpdateTaskInput,
    requestId: string,
  ): Promise<SharedTask | null>;
  list(options?: TaskListOptions): Promise<TaskPage>;
}

const taskStores = new AsyncLocalStorage<(sessionId: string) => TaskStore>();

/** Each agent resolves its own store so children never inherit their parent's authority. */
export function withTaskStore<T>(
  factory: (sessionId: string) => TaskStore,
  run: () => T,
): T {
  return taskStores.run(factory, run);
}

export function getTaskStore(sessionId: string): TaskStore | undefined {
  return taskStores.getStore()?.(sessionId);
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const HWM_FILENAME = "_hwm.json";

interface HighWaterMark {
  nextId: number;
}

// ---------------------------------------------------------------------------
// Directory management
// ---------------------------------------------------------------------------

function ensureDir(dir: string): void {
  mkdirSync(dir, { recursive: true });
}

function taskPath(tasksDir: string, id: number): string {
  return join(tasksDir, `${id}.json`);
}

function hwmPath(tasksDir: string): string {
  return join(tasksDir, HWM_FILENAME);
}

// ---------------------------------------------------------------------------
// High water mark
// ---------------------------------------------------------------------------

function readHighWaterMark(tasksDir: string): HighWaterMark {
  try {
    const raw = readFileSync(hwmPath(tasksDir), "utf-8");
    const parsed = JSON.parse(raw) as HighWaterMark;
    return { nextId: parsed.nextId ?? 1 };
  } catch {
    return { nextId: 1 };
  }
}

function writeHighWaterMark(tasksDir: string, hwm: HighWaterMark): void {
  writeFileSync(hwmPath(tasksDir), JSON.stringify(hwm), "utf-8");
}

// ---------------------------------------------------------------------------
// CRUD Operations
// ---------------------------------------------------------------------------

/**
 * Create a new task. Assigns a monotonically increasing ID via high water mark.
 */
export function createTask(tasksDir: string, input: CreateTaskInput): Task {
  ensureDir(tasksDir);

  const hwm = readHighWaterMark(tasksDir);
  const id = hwm.nextId;

  const now = new Date().toISOString();
  const task: Task = {
    id,
    subject: input.subject,
    description: input.description,
    status: "pending",
    objective: input.objective,
    technique: input.technique,
    metadata: input.metadata,
    createdAt: now,
    updatedAt: now,
  };

  // HWM first, then task file. If crash between the two writes,
  // we skip an ID (harmless) rather than reuse one (data loss).
  writeHighWaterMark(tasksDir, { nextId: id + 1 });
  writeFileSync(taskPath(tasksDir, id), JSON.stringify(task, null, 2), "utf-8");

  return task;
}

/**
 * Read a single task by ID. Returns null if not found.
 */
function getTask(tasksDir: string, id: number): Task | null {
  try {
    const raw = readFileSync(taskPath(tasksDir, id), "utf-8");
    return JSON.parse(raw) as Task;
  } catch {
    return null;
  }
}

/**
 * Update an existing task. Merges the update fields into the existing task.
 * Returns the updated task, or null if not found.
 */
export function updateTask(
  tasksDir: string,
  id: number,
  update: UpdateTaskInput,
): Task | null {
  const existing = getTask(tasksDir, id);
  if (!existing) return null;

  const updated: Task = {
    ...existing,
    ...(update.status !== undefined && { status: update.status }),
    ...(update.result !== undefined && { result: update.result }),
    ...(update.observation !== undefined && {
      observation: update.observation,
    }),
    ...(update.metadata !== undefined && {
      metadata: { ...existing.metadata, ...update.metadata },
    }),
    updatedAt: new Date().toISOString(),
  };

  writeFileSync(
    taskPath(tasksDir, id),
    JSON.stringify(updated, null, 2),
    "utf-8",
  );

  return updated;
}

/**
 * List all tasks, optionally filtered by status.
 * Returns tasks sorted by ID ascending.
 */
export function listTasks(
  tasksDir: string,
  filter?: { status?: TaskStatus },
): Task[] {
  let files: string[];
  try {
    files = readdirSync(tasksDir);
  } catch {
    return [];
  }

  const tasks: Task[] = [];
  for (const file of files) {
    // Skip non-task files (high water mark, etc.)
    if (!file.endsWith(".json") || file === HWM_FILENAME) continue;

    try {
      const raw = readFileSync(join(tasksDir, file), "utf-8");
      const task = JSON.parse(raw) as Task;
      if (filter?.status && task.status !== filter.status) continue;
      tasks.push(task);
    } catch {}
  }

  // Sort by ID ascending
  tasks.sort((a, b) => a.id - b.id);
  return tasks;
}

/**
 * Get a summary of task counts by status.
 * Accepts a pre-loaded task array to avoid redundant directory reads.
 */
export function getTaskSummary(
  tasksDir: string,
  preloaded?: Task[],
): TaskSummary {
  const tasks = preloaded ?? listTasks(tasksDir);
  return summarizeTasks(tasks);
}

export function summarizeTasks(tasks: readonly Task[]): TaskSummary {
  const counts = {
    pending: 0,
    in_progress: 0,
    completed: 0,
    failed: 0,
    blocked: 0,
  };
  for (const t of tasks) counts[t.status]++;
  return {
    total: tasks.length,
    ...counts,
  };
}

// ---------------------------------------------------------------------------
// Local shared TaskStore (file-backed for standalone multi-agent runs)
// ---------------------------------------------------------------------------

const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 100;

function toSharedTask(task: Task): SharedTask {
  return {
    ...task,
    ownerId: task.ownerId ?? null,
    revision: task.revision ?? 1,
  };
}

function requestFingerprint(value: unknown): string {
  return JSON.stringify(value, (_key, v) => {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      return Object.fromEntries(
        Object.keys(v as Record<string, unknown>)
          .sort()
          .map((k) => [k, (v as Record<string, unknown>)[k]]),
      );
    }
    return v;
  });
}

/**
 * File-backed {@link TaskStore} factory for standalone multi-agent runs.
 * Lead and workers share one `tasksDir` with the same ownership, revision,
 * and pagination contract as a hosted store.
 */
export function createLocalTaskStore(
  tasksDir: string,
  rootSessionId: string,
): (sessionId: string) => TaskStore {
  const seenCreates = new Map<string, { digest: string; taskId: number }>();
  const seenUpdates = new Map<string, { digest: string; taskId: number }>();

  return (sessionId: string): TaskStore => ({
    sessionId,
    async create(input, requestId) {
      if (
        sessionId !== rootSessionId &&
        input.ownerId !== undefined &&
        input.ownerId !== null &&
        input.ownerId !== sessionId
      ) {
        throw new Error(
          "Only the root session may assign tasks to another worker",
        );
      }

      const key = `${sessionId}\0${requestId}`;
      const digest = requestFingerprint(input);
      const prior = seenCreates.get(key);
      if (prior) {
        if (prior.digest !== digest) {
          throw new Error(
            "Task request ID was already used for a different change",
          );
        }
        const existing = getTask(tasksDir, prior.taskId);
        if (existing) return toSharedTask(existing);
      }

      ensureDir(tasksDir);
      const hwm = readHighWaterMark(tasksDir);
      const id = hwm.nextId;
      const now = new Date().toISOString();
      const task: SharedTask = {
        id,
        ownerId: input.ownerId ?? null,
        revision: 1,
        subject: input.subject,
        description: input.description,
        status: "pending",
        objective: input.objective,
        technique: input.technique,
        ...(input.metadata !== undefined && { metadata: input.metadata }),
        createdAt: now,
        updatedAt: now,
      };
      writeHighWaterMark(tasksDir, { nextId: id + 1 });
      writeFileSync(
        taskPath(tasksDir, id),
        JSON.stringify(task, null, 2),
        "utf-8",
      );
      seenCreates.set(key, { digest, taskId: id });
      return task;
    },

    async update(id, input, requestId) {
      const existingRaw = getTask(tasksDir, id);
      if (!existingRaw) return null;
      const existing = toSharedTask(existingRaw);

      const key = `${sessionId}\0${id}\0${requestId}`;
      const digest = requestFingerprint({ id, ...input });
      const prior = seenUpdates.get(key);
      if (prior) {
        if (prior.digest !== digest) {
          throw new Error(
            "Task request ID was already used for a different change",
          );
        }
        return existing;
      }

      if (
        input.expectedRevision !== undefined &&
        existing.revision !== input.expectedRevision
      ) {
        throw new Error(
          "Task changed since it was read. List tasks and retry with the current revision",
        );
      }

      if (sessionId !== rootSessionId) {
        if (
          existing.ownerId !== sessionId &&
          !(existing.ownerId === null && input.ownerId === sessionId)
        ) {
          throw new Error(
            "Claim an unowned task before updating it, or update a task you own",
          );
        }
        if (
          input.ownerId !== undefined &&
          input.ownerId !== null &&
          input.ownerId !== sessionId
        ) {
          throw new Error(
            "Only the root session may assign tasks to another worker",
          );
        }
      }

      const updated: SharedTask = {
        ...existing,
        ...(input.ownerId !== undefined && { ownerId: input.ownerId }),
        ...(input.status !== undefined && { status: input.status }),
        ...(input.result !== undefined && { result: input.result }),
        ...(input.observation !== undefined && {
          observation: input.observation,
        }),
        ...(input.metadata !== undefined && {
          metadata: { ...existing.metadata, ...input.metadata },
        }),
        revision: existing.revision + 1,
        updatedAt: new Date().toISOString(),
      };
      writeFileSync(
        taskPath(tasksDir, id),
        JSON.stringify(updated, null, 2),
        "utf-8",
      );
      seenUpdates.set(key, { digest, taskId: id });
      return updated;
    },

    async list(options) {
      const all = listTasks(tasksDir).map(toSharedTask);
      const summary = summarizeTasks(all);
      const filtered = all.filter((task) => {
        if (options?.status !== undefined && task.status !== options.status) {
          return false;
        }
        if (
          options?.ownerId !== undefined &&
          task.ownerId !== options.ownerId
        ) {
          return false;
        }
        if (options?.afterId !== undefined && task.id <= options.afterId) {
          return false;
        }
        return true;
      });
      const limit = Math.min(
        Math.max(1, options?.limit ?? DEFAULT_LIST_LIMIT),
        MAX_LIST_LIMIT,
      );
      const page = filtered.slice(0, limit);
      const nextCursor =
        filtered.length > limit ? (page[page.length - 1]?.id ?? null) : null;
      return { tasks: page, summary, nextCursor };
    },
  });
}
