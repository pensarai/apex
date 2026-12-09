import type { ChildProcess } from "node:child_process";
import { afterEach, describe, expect, it, vi } from "vitest";

const childProcess = vi.hoisted(() => ({
  execFileSync: vi.fn(),
  spawnSync: vi.fn(),
}));
vi.mock("node:child_process", () => childProcess);

const { descendantsForClose, killProcesses, processTree } = await import(
  "./processes"
);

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

  it("kills the tree at once when the snapshot times out", () => {
    vi.stubGlobal("process", { ...process, platform: "win32" });
    childProcess.execFileSync.mockImplementation(() => {
      throw new Error("ETIMEDOUT");
    });
    childProcess.spawnSync.mockClear();
    const launcher = { pid: 100, exitCode: null, signalCode: null };
    expect(
      descendantsForClose(launcher as unknown as ChildProcess, 2_000),
    ).toEqual([]);
    expect(childProcess.spawnSync.mock.lastCall?.[1]).toEqual([
      "/pid",
      "100",
      "/T",
      "/F",
    ]);
  });
});
