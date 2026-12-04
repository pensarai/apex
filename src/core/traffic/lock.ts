import { constants } from "node:fs";
import { mkdir, open, realpath } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

interface LockDatabase {
  exec(sql: string): void;
  close(): void;
}

const requireModule = createRequire(import.meta.url);

export async function withTrafficLock<T>(
  path: string,
  operation: () => Promise<T>,
): Promise<T> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const file = await open(
    path,
    constants.O_CREAT | constants.O_WRONLY | constants.O_NOFOLLOW,
    0o600,
  );
  await file.close();
  const mod = requireModule(
    typeof Bun !== "undefined" ? "bun:sqlite" : "node:sqlite",
  ) as {
    Database?: new (path: string) => LockDatabase;
    DatabaseSync?: new (path: string) => LockDatabase;
  };
  const Database = mod.Database ?? mod.DatabaseSync;
  if (!Database) throw new Error("SQLite runtime is unavailable");
  const db = new Database(await realpath(path));
  let acquired = false;
  try {
    db.exec("PRAGMA busy_timeout = 0");
    for (let attempt = 0; attempt < 40; attempt++) {
      try {
        db.exec("BEGIN EXCLUSIVE");
        acquired = true;
        break;
      } catch (error) {
        const failure = error as { code?: string; errcode?: number };
        if (failure.code !== "SQLITE_BUSY" && failure.errcode !== 5)
          throw error;
        await delay(25);
      }
    }
    if (!acquired) throw new Error("Traffic store is busy");
    // SQLite releases the OS lock on process death; never unlink its stable inode.
    return await operation();
  } finally {
    try {
      if (acquired) db.exec("ROLLBACK");
    } finally {
      db.close();
    }
  }
}
