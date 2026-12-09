import { type ChildProcess, execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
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
 */
export function processTree(
  child: ChildProcess | undefined,
  timeoutMs: number,
): number[] | undefined {
  if (!isRunning(child) || child.pid === undefined) return [];
  const table = processTable(timeoutMs);
  if (table === undefined) return undefined;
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
  const queue = [child.pid];
  while (queue.length > 0) {
    for (const pid of children.get(queue.shift()!) ?? []) {
      found.push(pid);
      queue.push(pid);
    }
  }
  return found;
}

/** Lines of "pid ppid [start time]" for every process, or undefined when they can't be read. */
function processTable(timeoutMs: number): string | undefined {
  const [command, args] =
    process.platform === "win32"
      ? [
          POWERSHELL,
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_Process | ForEach-Object { '{0} {1} {2}' -f $_.ProcessId, $_.ParentProcessId, $(if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { 0 }) }",
          ],
        ]
      : [PS_PATHS.find((path) => existsSync(path)), ["-A", "-o", "pid=,ppid="]];
  if (!command) return undefined;
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: timeoutMs,
      windowsHide: true,
    });
  } catch {
    return undefined;
  }
}

/**
 * The descendants to kill once a close ends. On Windows, without a snapshot
 * nothing finds them once the launcher exits, so the tree is killed now.
 */
export function descendantsForClose(
  child: ChildProcess | undefined,
  timeoutMs: number,
): number[] {
  const tree = processTree(child, timeoutMs);
  if (tree) return tree;
  if (process.platform === "win32") killProcesses(child, [], timeoutMs);
  return [];
}

/**
 * Kills the child and the descendants listed before it exited: a launcher
 * that exits first leaves its server running with no parent to find it by.
 */
export function killProcesses(
  child: ChildProcess | undefined,
  descendants: number[],
  timeoutMs: number,
) {
  if (isRunning(child)) {
    if (process.platform === "win32" && child.pid) {
      spawnSync(TASKKILL, ["/pid", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
        timeout: timeoutMs,
        windowsHide: true,
      });
    } else {
      try {
        child.kill("SIGKILL");
      } catch {
        // Already gone.
      }
    }
  }
  for (const pid of descendants) {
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
