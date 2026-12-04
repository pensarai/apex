import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { withFileLock } from "./file-lock";

let directory: string;
let lockPath: string;

beforeEach(() => {
  directory = mkdtempSync(path.join(os.tmpdir(), "apex-lock-test-"));
  lockPath = path.join(directory, "test.lock");
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

describe("withFileLock", () => {
  it("runs holders one at a time", async () => {
    let active = 0;
    let maxActive = 0;
    await Promise.all(
      Array.from({ length: 5 }, () =>
        withFileLock(lockPath, async () => {
          active += 1;
          maxActive = Math.max(maxActive, active);
          await new Promise((resolve) => setTimeout(resolve, 10));
          active -= 1;
        }),
      ),
    );
    expect(maxActive).toBe(1);
    expect(existsSync(lockPath)).toBe(false);
  });

  it("lets a holder re-enter without deadlocking", async () => {
    const result = await withFileLock(lockPath, () =>
      withFileLock(lockPath, async () => "nested"),
    );
    expect(result).toBe("nested");
  });

  it("releases the lock when the holder throws", async () => {
    await expect(
      withFileLock(lockPath, async () => {
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    expect(existsSync(lockPath)).toBe(false);
  });

  it("takes over a lock left behind by a crashed process", async () => {
    writeFileSync(lockPath, "12345\n");
    const longAgo = new Date(Date.now() - 60_000);
    utimesSync(lockPath, longAgo, longAgo);

    await expect(withFileLock(lockPath, async () => "acquired")).resolves.toBe(
      "acquired",
    );
  });

  it("lets only one waiter take over a stale lock", async () => {
    writeFileSync(lockPath, "12345\n");
    const longAgo = new Date(Date.now() - 60_000);
    utimesSync(lockPath, longAgo, longAgo);

    let active = 0;
    let maxActive = 0;
    await Promise.all(
      Array.from({ length: 8 }, () =>
        withFileLock(lockPath, async () => {
          active += 1;
          maxActive = Math.max(maxActive, active);
          await new Promise((resolve) => setTimeout(resolve, 5));
          active -= 1;
        }),
      ),
    );
    expect(maxActive).toBe(1);
  });

  it("leaves a lock it no longer owns in place", async () => {
    await withFileLock(lockPath, async () => {
      writeFileSync(lockPath, "another process\n");
    });
    expect(readFileSync(lockPath, "utf8")).toBe("another process\n");
  });
});
