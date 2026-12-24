import {
  type ChildProcess,
  execFile,
  execFileSync,
  spawnSync,
} from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

// Absolute paths, so a binary of the same name in the working directory never runs.
const PS_PATHS = ["/bin/ps", "/usr/bin/ps", "/run/current-system/sw/bin/ps"];
const SYSTEM32 = join(process.env.SystemRoot ?? "C:\\Windows", "System32");
const TASKKILL = join(SYSTEM32, "taskkill.exe");
const POWERSHELL = join(
  SYSTEM32,
  "WindowsPowerShell",
  "v1.0",
  "powershell.exe",
);

/**
 * The child's descendants, deepest last; empty when it has exited, and
 * undefined when the process table can't be read within `timeoutMs`.
 * Blocks while it lists: only for an exit handler, which can't await.
 */
export function processTree(
  child: ChildProcess | undefined,
  timeoutMs: number,
): number[] | undefined {
  if (!isRunning(child) || child.pid === undefined) return [];
  const listing = processListing();
  if (!listing) return undefined;
  try {
    const table = execFileSync(listing.command, listing.args, {
      ...listingOptions(timeoutMs),
      stdio: ["ignore", "pipe", "ignore"],
    });
    return descendantsIn(table, child.pid);
  } catch {
    return undefined;
  }
}

/**
 * The descendants to kill once a close ends, listed without blocking the
 * event loop. On Windows, without a snapshot nothing finds them once the
 * launcher exits, so the tree is killed now.
 */
export async function descendantsForClose(
  child: ChildProcess | undefined,
  timeoutMs: number,
): Promise<number[]> {
  if (!isRunning(child) || child.pid === undefined) return [];
  const listing = processListing();
  const table =
    listing &&
    (await new Promise<string | undefined>((resolve) => {
      try {
        execFile(
          listing.command,
          listing.args,
          listingOptions(timeoutMs),
          (error, stdout) => resolve(error ? undefined : stdout),
        );
      } catch {
        // A sandbox can refuse the spawn itself (EPERM).
        resolve(undefined);
      }
    }));
  if (table !== undefined) return descendantsIn(table, child.pid);
  if (process.platform === "win32") await taskkill(child.pid, timeoutMs);
  return [];
}

/** Parses lines of "pid ppid [start time]" into `root`'s descendants. */
function descendantsIn(table: string, root: number): number[] {
  const rows = table.split("\n").flatMap((line) => {
    const [pid, ppid, started] = line.trim().split(/\s+/).map(Number);
    return pid && ppid !== undefined ? [{ pid, ppid, started }] : [];
  });
  const startedAt = new Map(rows.map((row) => [row.pid, row.started]));
  const children = new Map<number, number[]>();
  for (const { pid, ppid, started } of rows) {
    // Windows keeps a dead parent's id on its children, and may give that id
    // to a newer process: a parent can't have started after its child.
    const parentStarted = startedAt.get(ppid);
    if (started && parentStarted && parentStarted > started) continue;
    children.set(ppid, [...(children.get(ppid) ?? []), pid]);
  }
  const found: number[] = [];
  const queue = [root];
  while (queue.length > 0) {
    for (const pid of children.get(queue.shift()!) ?? []) {
      found.push(pid);
      queue.push(pid);
    }
  }
  return found;
}

/** The command that prints every process's "pid ppid [start time]", if there is one. */
function processListing(): { command: string; args: string[] } | undefined {
  if (process.platform === "win32") {
    return {
      command: POWERSHELL,
      args: [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance Win32_Process | ForEach-Object { '{0} {1} {2}' -f $_.ProcessId, $_.ParentProcessId, $(if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { 0 }) }",
      ],
    };
  }
  const command = PS_PATHS.find((path) => existsSync(path));
  return command ? { command, args: ["-A", "-o", "pid=,ppid="] } : undefined;
}

function listingOptions(timeoutMs: number) {
  return { encoding: "utf8" as const, timeout: timeoutMs, windowsHide: true };
}

function taskkillArgs(pid: number): string[] {
  return ["/pid", String(pid), "/T", "/F"];
}

/**
 * Kills the child and the descendants listed before it exited: a launcher
 * that exits first leaves its server running with no parent to find it by.
 * Blocks on Windows while taskkill runs: only for an exit handler.
 */
export function killProcesses(
  child: ChildProcess | undefined,
  descendants: number[],
  timeoutMs: number,
) {
  if (isRunning(child)) {
    if (
      process.platform !== "win32" ||
      !child.pid ||
      !taskkillSync(child.pid, timeoutMs)
    ) {
      killChild(child);
    }
  }
  killPids(descendants);
}

/** Whether taskkill ran and succeeded; a sandbox can refuse it. */
function taskkillSync(pid: number, timeoutMs: number): boolean {
  try {
    const result = spawnSync(TASKKILL, taskkillArgs(pid), {
      stdio: "ignore",
      timeout: timeoutMs,
      windowsHide: true,
    });
    return !result.error && result.status === 0;
  } catch {
    return false;
  }
}

/**
 * Each pid's start time, where the platform gives one cheaply (Linux), so a
 * kill long after the listing can tell a reused pid from the process listed.
 */
export function processStarts(pids: number[]): Map<number, number> {
  const starts = new Map<number, number>();
  for (const pid of pids) {
    const start = processStart(pid);
    if (start !== undefined) starts.set(pid, start);
  }
  return starts;
}

/** Field 22 of `/proc/<pid>/stat`, after the parenthesised command name. */
function processStart(pid: number): number | undefined {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    const start = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]);
    return Number.isFinite(start) ? start : undefined;
  } catch {
    return undefined;
  }
}

/**
 * {@link killProcesses} without blocking the event loop. A descendant whose
 * start time no longer matches `starts` has exited and its pid been reused.
 */
export async function killProcessesAfterClose(
  child: ChildProcess | undefined,
  descendants: number[],
  timeoutMs: number,
  starts: Map<number, number> = new Map(),
) {
  if (isRunning(child)) {
    if (process.platform === "win32" && child.pid) {
      await taskkill(child.pid, timeoutMs);
    } else {
      killChild(child);
    }
  }
  killPids(
    descendants.filter(
      (pid) => !starts.has(pid) || processStart(pid) === starts.get(pid),
    ),
  );
}

function taskkill(pid: number, timeoutMs: number): Promise<void> {
  return new Promise((resolve) => {
    try {
      execFile(
        TASKKILL,
        taskkillArgs(pid),
        { timeout: timeoutMs, windowsHide: true },
        () => resolve(),
      );
    } catch {
      resolve();
    }
  });
}

function killChild(child: ChildProcess) {
  try {
    child.kill("SIGKILL");
  } catch {
    // Already gone.
  }
}

function killPids(pids: number[]) {
  for (const pid of pids) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already gone.
    }
  }
}

function isRunning(child: ChildProcess | undefined): child is ChildProcess {
  return !!child && child.exitCode === null && child.signalCode === null;
}
