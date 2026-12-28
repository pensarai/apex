import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { join } from "node:path";
import { afterAll, expect, it } from "vitest";

const fixture = join(import.meta.dirname, "__tests__/reasoning-control.tsx");
const scenarioTimeout = 30_000;

let worker: ChildProcess | undefined;
afterAll(() => {
  worker?.kill();
});

it.each([
  "effort",
  "toggle",
  "unknown",
  "compact",
])("renders and operates the %s model picker", async (scenario) => {
  worker ??= spawn("bun", [fixture], {
    stdio: ["ignore", "inherit", "inherit", "ipc"],
  });
  if (!worker.connected) throw new Error("Model picker worker disconnected");

  const pending = new AbortController();
  const options = { signal: pending.signal };
  const timeout = setTimeout(() => pending.abort(), scenarioTimeout);
  try {
    const result = Promise.race([
      once(worker, "message", options).then(
        ([message]) => message as { error?: string },
      ),
      once(worker, "exit", options).then(([code, signal]) => {
        throw new Error(`Model picker worker exited: ${signal ?? code}`);
      }),
    ]);
    worker.send(scenario);
    const { error } = await result;
    if (error !== undefined) throw new Error(error);
  } finally {
    clearTimeout(timeout);
    if (pending.signal.aborted) {
      worker.kill();
      worker = undefined;
    }
    pending.abort();
  }
});

it("renders and operates the inference model picker", () => {
  const result = spawnSync("bun", [fixture, "inference"], {
    encoding: "utf8",
    timeout: scenarioTimeout,
  });
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
});
