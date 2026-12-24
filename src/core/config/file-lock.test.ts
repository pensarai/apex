import { spawn } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import fsPromises from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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

  it("closes the handle and removes the lock when writing the owner fails", async () => {
    const realOpen = fsPromises.open.bind(fsPromises);
    const closeSpy = vi.fn();
    let failOnce = true;
    const openSpy = vi
      .spyOn(fsPromises, "open")
      .mockImplementation(async (...args) => {
        const handle = await realOpen(...args);
        if (!failOnce) return handle;
        failOnce = false;
        const realClose = handle.close.bind(handle);
        return Object.assign(handle, {
          writeFile: async () => {
            throw Object.assign(new Error("ENOSPC: no space left on device"), {
              code: "ENOSPC",
            });
          },
          close: async () => {
            closeSpy();
            return realClose();
          },
        });
      });

    try {
      await expect(withFileLock(lockPath, async () => "never")).rejects.toThrow(
        "ENOSPC",
      );
      expect(closeSpy).toHaveBeenCalledTimes(1);
      expect(existsSync(lockPath)).toBe(false);

      // Immediate reacquisition succeeds without waiting for stale recovery.
      await expect(
        withFileLock(lockPath, async () => "recovered"),
      ).resolves.toBe("recovered");
    } finally {
      openSpy.mockRestore();
    }
  });

  it.skipIf(process.platform === "win32")(
    "does not reclaim an aged lock while its owning process is still alive (suspended)",
    async () => {
      const child = spawn(
        process.execPath,
        ["-e", "setTimeout(() => {}, 30000)"],
        { stdio: "ignore" },
      );
      try {
        expect(child.pid).toBeDefined();
        writeFileSync(lockPath, `${child.pid} suspended-owner\n`);
        const longAgo = new Date(Date.now() - 60_000);
        utimesSync(lockPath, longAgo, longAgo);

        // Suspend the owning process and verify a waiter does NOT steal the lock.
        process.kill(child.pid!, "SIGSTOP");
        let acquired = false;
        const waiter = withFileLock(lockPath, async () => {
          acquired = true;
          return "after-release";
        });

        await new Promise((resolve) => setTimeout(resolve, 200));
        expect(acquired).toBe(false);

        // Resume and simulate the owner finishing and releasing its lock.
        process.kill(child.pid!, "SIGCONT");
        rmSync(lockPath, { force: true });

        await expect(waiter).resolves.toBe("after-release");
      } finally {
        try {
          if (child.pid) process.kill(child.pid, "SIGKILL");
        } catch {
          // Already exited
        }
      }
    },
  );
});
