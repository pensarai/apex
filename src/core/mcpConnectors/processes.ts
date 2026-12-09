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

/** The child's descendants, deepest last; empty when it has exited. */
export function processTree(child: ChildProcess | undefined): number[] {
  if (!isRunning(child) || child.pid === undefined) return [];
  const table = processTable();
  if (!table) return [];
  const children = new Map<number, number[]>();
  for (const line of table.split("\n")) {
    const [pid, ppid] = line.trim().split(/\s+/).map(Number);
    if (!pid || ppid === undefined) continue;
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

/** Lines of "pid ppid" for every process, or undefined when they can't be read. */
function processTable(): string | undefined {
  const [command, args] =
    process.platform === "win32"
      ? [
          POWERSHELL,
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_Process | ForEach-Object { '{0} {1}' -f $_.ProcessId, $_.ParentProcessId }",
          ],
        ]
      : [PS_PATHS.find((path) => existsSync(path)), ["-A", "-o", "pid=,ppid="]];
  if (!command) return undefined;
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      windowsHide: true,
    });
  } catch {
    return undefined;
  }
}

/**
 * Kills the child and the descendants listed before it exited: a launcher
 * that exits first leaves its server running with no parent to find it by.
 */
export function killProcesses(
  child: ChildProcess | undefined,
  descendants: number[],
) {
  if (isRunning(child)) {
    if (process.platform === "win32" && child.pid) {
      spawnSync(TASKKILL, ["/pid", String(child.pid), "/T", "/F"], {
        stdio: "ignore",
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
