import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs/promises";

// Holders release in well under this; an older lock belongs to a crashed process.
const STALE_LOCK_MS = 30_000;
const ACQUIRE_TIMEOUT_MS = 20_000;

const heldLocks = new AsyncLocalStorage<ReadonlySet<string>>();

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

async function acquire(lockPath: string): Promise<void> {
  const deadline = Date.now() + ACQUIRE_TIMEOUT_MS;
  for (;;) {
    try {
      const handle = await fs.open(lockPath, "wx", 0o600);
      await handle.writeFile(`${process.pid}\n`);
      await handle.close();
      return;
    } catch (error) {
      if (errorCode(error) !== "EEXIST") throw error;
    }

    const stat = await fs.stat(lockPath).catch(() => null);
    if (stat && Date.now() - stat.mtimeMs > STALE_LOCK_MS) {
      await fs.rm(lockPath, { force: true });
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

/**
 * Run `fn` while holding an exclusive lock file shared by every process.
 * Re-entrant within one async call chain, so a holder can call other locked helpers.
 */
export async function withFileLock<T>(
  lockPath: string,
  fn: () => Promise<T>,
): Promise<T> {
  const held = heldLocks.getStore();
  if (held?.has(lockPath)) return fn();

  await acquire(lockPath);
  try {
    return await heldLocks.run(new Set([...(held ?? []), lockPath]), fn);
  } finally {
    await fs.rm(lockPath, { force: true });
  }
}
