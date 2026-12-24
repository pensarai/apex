import { type ChildProcess, spawn } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import { afterAll, it } from "vitest";

let worker: ChildProcess | undefined;
afterAll(() => {
  worker?.kill();
});

it.each([
  "direct-run-offline",
  "list-attach-detach",
  "approval-and-control-binding",
  "approval-acks-before-watch-refresh",
  "busy-controls-consume-shortcuts",
  "sticky-worker-error",
  "late-open-detach",
  "scroll-transcript",
  "spec-start-once",
  "spec-start-back-to-list",
  "spec-start-viewing-other-run",
  "list-refresh-keeps-selection",
  "list-refresh-preserves-pending-move",
  "list-refresh-replaces-vanished-selection",
  "resume-uncertain",
  "resume-rejected",
  "spec-start-uncertain",
  "sequential-controls-before-watch-refresh",
  "control-ack-keeps-newer-watch",
  "control-stale-watch-keeps-ack",
  "blockers-survive-actions-after-retirement",
  "control-new-attempt-watch-beats-old-ack",
])("recorded-runs dialog lifecycle: %s", async (scenario) => {
  // OpenTUI's native buffer bindings and bun:test mock.module run in Bun.
  worker ??= spawn(
    "bun",
    [join(import.meta.dirname, "__tests__/recorded-runs-lifecycle.tsx")],
    { stdio: ["ignore", "inherit", "inherit", "ipc"] },
  );
  if (!worker.connected) throw new Error("Recorded Runs worker disconnected");

  const pending = new AbortController();
  const options = { signal: pending.signal };
  const timeout = setTimeout(() => pending.abort(), 20_000);
  try {
    const result = Promise.race([
      once(worker, "message", options).then(
        ([message]) => message as { error?: string },
      ),
      once(worker, "exit", options).then(([code, signal]) => {
        throw new Error(`Recorded Runs worker exited: ${signal ?? code}`);
      }),
    ]);
    worker.send(scenario);
    const { error } = await result;
    if (error !== undefined) throw new Error(error);
  } finally {
    clearTimeout(timeout);
    if (pending.signal.aborted) worker.kill();
    pending.abort();
  }
});
