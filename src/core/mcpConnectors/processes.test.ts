import type { ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";

const childProcess = vi.hoisted(() => ({
  execFile: vi.fn(),
  execFileSync: vi.fn(),
  spawnSync: vi.fn(),
}));
vi.mock("node:child_process", () => childProcess);

const {
  descendantsForClose,
  killProcesses,
  killProcessesAfterClose,
  processStarts,
  processTree,
} = await import("./processes");

describe("process tree on Windows", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("kills a server whose launcher exited after the snapshot", () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.execFileSync.mockReturnValue(
      "100 4\r\n200 100\r\n300 200\r\n400 4\r\n",
    );
    const launcher = { pid: 100, exitCode: null, signalCode: null };
    const tree = processTree(launcher as unknown as ChildProcess, 2_000);
    expect(tree).toEqual([200, 300]);

    Object.assign(launcher, { exitCode: 0 });
    const kill = vi.fn();
    vi.stubGlobal("process", { ...process, platform: "win32", kill });
    killProcesses(launcher as unknown as ChildProcess, tree ?? [], 2_000);

    expect(childProcess.spawnSync).not.toHaveBeenCalled();
    expect(kill.mock.calls.map(([pid]) => pid)).toEqual([200, 300]);
  });

  it.each([
    ["refused", () => ({ error: new Error("spawn EPERM") })],
    [
      "refused by a throw",
      () => {
        throw Object.assign(new Error("spawn EPERM"), { code: "EPERM" });
      },
    ],
    ["unsuccessful", () => ({ status: 1 })],
  ])("kills the child itself on exit when taskkill is %s", (_, taskkill) => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.spawnSync.mockReset().mockImplementation(taskkill);
    const child = { pid: 100, exitCode: null, signalCode: null, kill: vi.fn() };
    killProcesses(child as unknown as ChildProcess, [], 2_000);

    expect(childProcess.spawnSync).toHaveBeenCalledTimes(1);
    expect(child.kill).toHaveBeenCalledWith("SIGKILL");
  });

  it("leaves the child to taskkill on exit when it succeeds", () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.spawnSync.mockReset().mockReturnValue({ status: 0 });
    const child = { pid: 100, exitCode: null, signalCode: null, kill: vi.fn() };
    killProcesses(child as unknown as ChildProcess, [], 2_000);

    expect(childProcess.spawnSync).toHaveBeenCalledTimes(1);
    expect(child.kill).not.toHaveBeenCalled();
  });

  it("skips an older process whose dead parent's id a launcher reused", () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    // 300 outlived its parent, also numbered 100, long before the launcher started.
    childProcess.execFileSync.mockReturnValue(
      "100 4 5000\r\n200 100 6000\r\n300 100 1000\r\n",
    );
    const launcher = { pid: 100, exitCode: null, signalCode: null };
    expect(processTree(launcher as unknown as ChildProcess, 2_000)).toEqual([
      200,
    ]);
  });

  it("bounds the process listing by the close timeout", () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.execFileSync.mockReturnValue("");
    processTree(
      { pid: 100, exitCode: null, signalCode: null } as unknown as ChildProcess,
      1_500,
    );
    expect(childProcess.execFileSync.mock.lastCall?.[2]).toMatchObject({
      timeout: 1_500,
    });
  });

  it("kills the tree at once when the snapshot times out", async () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.execFile.mockImplementation((command, _args, _opts, done) =>
      command.endsWith("powershell.exe")
        ? done(new Error("ETIMEDOUT"), "")
        : done(null, ""),
    );
    const launcher = { pid: 100, exitCode: null, signalCode: null };
    expect(
      await descendantsForClose(launcher as unknown as ChildProcess, 2_000),
    ).toEqual([]);
    expect(childProcess.execFile.mock.lastCall?.[1]).toEqual([
      "/pid",
      "100",
      "/T",
      "/F",
    ]);
  });

  it("lists nothing for a close when the listing is refused at spawn", async () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.execFile.mockImplementation(() => {
      throw Object.assign(new Error("spawn EPERM"), { code: "EPERM" });
    });
    const launcher = { pid: 100, exitCode: null, signalCode: null };
    await expect(
      descendantsForClose(launcher as unknown as ChildProcess, 2_000),
    ).resolves.toEqual([]);
  });

  it("lists for a close without blocking, so servers close side by side", async () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.execFileSync.mockClear();
    childProcess.spawnSync.mockClear();
    childProcess.execFile.mockImplementation((_command, _args, _opts, done) => {
      setTimeout(() => done(null, "100 4\r\n200 100\r\n"), 300);
    });
    const launcher = {
      pid: 100,
      exitCode: null,
      signalCode: null,
    } as unknown as ChildProcess;
    const started = Date.now();
    const trees = await Promise.all(
      [1, 2, 3].map(() => descendantsForClose(launcher, 2_000)),
    );
    expect(trees).toEqual([[200], [200], [200]]);
    expect(Date.now() - started).toBeLessThan(800);
    expect(childProcess.execFileSync).not.toHaveBeenCalled();
    expect(childProcess.spawnSync).not.toHaveBeenCalled();
  });
});

describe("killing after a close", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  (existsSync("/proc/self") ? it : it.skip)(
    "skips a descendant whose pid now belongs to a newer process",
    async () => {
      const listed = processStarts([process.pid]);
      expect(listed.get(process.pid)).toBeTypeOf("number");
      const kill = vi.fn();
      vi.stubGlobal("process", { ...process, kill });

      const reused = new Map([[process.pid, listed.get(process.pid)! - 1]]);
      await killProcessesAfterClose(undefined, [process.pid], 2_000, reused);
      expect(kill).not.toHaveBeenCalled();

      await killProcessesAfterClose(undefined, [process.pid], 2_000, listed);
      expect(kill).toHaveBeenCalledWith(process.pid, "SIGKILL");
    },
  );
});
