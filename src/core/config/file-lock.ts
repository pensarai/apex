import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import fs from "node:fs/promises";

// Holders touch the lock every HEARTBEAT_MS, so one older than STALE_LOCK_MS belongs to a dead process.
const HEARTBEAT_MS = 5_000;
const STALE_LOCK_MS = 30_000;
const ACQUIRE_TIMEOUT_MS = 60_000;

const heldLocks = new AsyncLocalStorage<ReadonlySet<string>>();

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

async function createExclusive(file: string, owner: string): Promise<boolean> {
  let handle: fs.FileHandle;
  try {
    handle = await fs.open(file, "wx", 0o600);
  } catch (error) {
    if (errorCode(error) === "EEXIST") return false;
    throw error;
  }
  let written = false;
  try {
    await handle.writeFile(owner);
    written = true;
    return true;
  } finally {
    await handle.close().catch(() => {});
    if (!written) {
      await fs.rm(file, { force: true }).catch(() => {});
    }
  }
}

function parseOwnerPid(contents: string): number | null {
  const match = /^(\d+)\s+\S+/.exec(contents.trim());
  if (!match) return null;
  const pid = Number(match[1]);
  return Number.isSafeInteger(pid) && pid > 0 ? pid : null;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return errorCode(error) !== "ESRCH";
  }
}

async function isStale(file: string): Promise<boolean> {
  const stat = await fs.stat(file).catch(() => null);
  if (stat === null || Date.now() - stat.mtimeMs <= STALE_LOCK_MS) {
    return false;
  }
  const contents = await fs.readFile(file, "utf8").catch(() => null);
  if (contents === null) return false;
  const pid = parseOwnerPid(contents);
  if (pid !== null && isPidAlive(pid)) return false;
  return true;
}

/**
 * Removes an abandoned lock. Waiters take a second lock first and re-check
 * staleness under it, so two waiters can't both remove "the" stale lock and
 * delete a fresh one in between.
 */
async function removeStaleLock(lockPath: string): Promise<void> {
  const takeover = `${lockPath}.takeover`;
  if (!(await createExclusive(takeover, `${process.pid} ${randomUUID()}\n`))) {
    if (await isStale(takeover)) await fs.rm(takeover, { force: true });
    return;
  }
  try {
    if (await isStale(lockPath)) await fs.rm(lockPath, { force: true });
  } finally {
    await fs.rm(takeover, { force: true });
  }
}

async function acquire(lockPath: string, owner: string): Promise<void> {
  const deadline = Date.now() + ACQUIRE_TIMEOUT_MS;
  for (;;) {
    if (await createExclusive(lockPath, owner)) return;
    if (await isStale(lockPath)) {
      await removeStaleLock(lockPath);
      continue;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `Timed out waiting for ${lockPath}. Remove it if no other pensar process is running.`,
      );
    }
    await sleep(20 + Math.random() * 60);
  }
}

async function release(lockPath: string, owner: string): Promise<void> {
  const current = await fs.readFile(lockPath, "utf8").catch(() => null);
  if (current === owner) await fs.rm(lockPath, { force: true });
}

/**
 * Runs `fn` while holding an exclusive lock file shared by every pensar
 * process. Re-entrant within one async call chain.
 */
export async function withFileLock<T>(
  lockPath: string,
  fn: () => Promise<T>,
): Promise<T> {
  const held = heldLocks.getStore();
  if (held?.has(lockPath)) return fn();

  const owner = `${process.pid} ${randomUUID()}\n`;
  await acquire(lockPath, owner);
  const heartbeat = setInterval(() => {
    const now = new Date();
    fs.utimes(lockPath, now, now).catch(() => {});
  }, HEARTBEAT_MS);
  heartbeat.unref();
  try {
    return await heldLocks.run(new Set([...(held ?? []), lockPath]), fn);
  } finally {
    clearInterval(heartbeat);
    await release(lockPath, owner);
  }
}
