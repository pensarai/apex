import pLimit from "p-limit";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AppInfo } from "../agents/whitebox-attack-surface/types";
import { type SubagentSpawner, spawnBatch } from "../harness/subagentSpawner";
import type { ConsolidatedEndpoint } from "../integrations/surface/types";
import type { SessionInfo } from "../session";
import { runWithBoundedConcurrency } from "../utils/concurrency";

// Tracks how many mocked code agent runs are executing at once so we can assert
// the workflow's shared limiter actually bounds total concurrency.
const tracker = vi.hoisted(() => {
  let live = 0;
  let peak = 0;
  let total = 0;
  return {
    reset() {
      live = 0;
      peak = 0;
      total = 0;
    },
    get peak() {
      return peak;
    },
    get total() {
      return total;
    },
    async run() {
      live++;
      total++;
      if (live > peak) peak = live;
      // Hold the "slot" across a macrotask so concurrent runs actually overlap.
      await new Promise((r) => setTimeout(r, 1));
      live--;
    },
  };
});

import { runAppEndpointDocumentation } from "./endpointDocumentation";

const codeSpawner = {
  async spawn() {
    await tracker.run();
    return { summary: "ok", endpointsDocumented: 1 };
  },
  spawnMany: (
    items: unknown[],
    worker: (item: unknown, i: number) => Promise<unknown>,
    opts: { concurrency: number },
  ) => runWithBoundedConcurrency(items, opts.concurrency, worker),
} as unknown as SubagentSpawner;

const nativeSpawner: SubagentSpawner = {
  ...codeSpawner,
  supportsBatchLimiter: true,
  spawnBatch(requests, opts) {
    const slots = pLimit(opts.concurrency);
    return Promise.allSettled(
      requests.map((request) =>
        slots(() => {
          const run = () => {
            opts.abortSignal?.throwIfAborted();
            return codeSpawner.spawn(request);
          };
          return opts.limiter ? opts.limiter(run) : run();
        }),
      ),
    );
  },
};

const NUM_APPS = 50;
const ENDPOINTS_PER_APP = 100;
const CAP = 12;
// Mirror the workflow's Phase 2 app-level fan-out (DEFAULT_CONCURRENCY) and the
// per-app endpoint fan-out (ENDPOINT_DOCUMENTATION_CONCURRENCY) so the control
// reproduces the real pre-fix peak (APP_CONCURRENCY * ENDPOINT_CONCURRENCY).
const APP_CONCURRENCY = 5;

function makeApp(name: string): AppInfo {
  return {
    name,
    framework: "express",
    description: "synthetic",
    location: `apps/${name}`,
    type: "api",
  };
}

function makeEndpoints(n: number, appName: string): ConsolidatedEndpoint[] {
  return Array.from({ length: n }, (_, i) => ({
    method: ["GET"],
    kind: "api",
    path: `/api/${appName}/r${i}`,
    handler: "handler",
    file: `apps/${appName}/r${i}.ts`,
    line: i + 1,
    framework: "express",
    auth: [],
    internal: false,
  }));
}

async function runAllApps(
  agentLimiter?: <T>(fn: () => Promise<T>) => Promise<T>,
  spawner = codeSpawner,
): Promise<void> {
  const apps = Array.from({ length: NUM_APPS }, (_, a) => `app${a}`);
  // Same two-level nesting the workflow uses: up to APP_CONCURRENCY apps run at
  // once, each documenting its endpoints. The shared `agentLimiter` (when given)
  // is the only thing bounding the *total* across apps.
  await runWithBoundedConcurrency(apps, APP_CONCURRENCY, (name) =>
    runAppEndpointDocumentation({
      codebasePath: "/repo",
      endpointArtifactsDir: "/repo/assets/app",
      app: makeApp(name),
      endpoints: makeEndpoints(ENDPOINTS_PER_APP, name),
      frameworks: ["express"],
      model: "test-model",
      session: {} as unknown as SessionInfo,
      agentLimiter,
      subagentSpawner: spawner,
    }),
  );
}

describe("endpoint documentation concurrency (50 apps x 100 endpoints)", () => {
  beforeEach(() => tracker.reset());

  it("bounds total concurrent agents to the shared limiter across all apps", async () => {
    const slots = pLimit(CAP);
    const agentLimiter = <T>(fn: () => Promise<T>): Promise<T> => slots(fn);

    await runAllApps(agentLimiter);

    // All 5000 endpoints were processed...
    expect(tracker.total).toBe(NUM_APPS * ENDPOINTS_PER_APP);
    // ...but never more than CAP ran at once, regardless of app count.
    expect(tracker.peak).toBeLessThanOrEqual(CAP);
  });

  it("control: without the shared limiter concurrency multiplies past the cap", async () => {
    await runAllApps(undefined);

    expect(tracker.total).toBe(NUM_APPS * ENDPOINTS_PER_APP);
    // Pre-fix peak = APP_CONCURRENCY (5) * ENDPOINT_DOCUMENTATION_CONCURRENCY
    // (10) = ~50, independent of how many endpoints — and it grows with more
    // apps allowed in flight. Well above the bounded cap.
    expect(tracker.peak).toBeGreaterThanOrEqual(APP_CONCURRENCY * 8);
  });
});

it("bounds native batches across apps without losing any child descriptors", async () => {
  tracker.reset();
  await runAllApps(pLimit(CAP), nativeSpawner);
  expect(tracker.total).toBe(NUM_APPS * ENDPOINTS_PER_APP);
  expect(tracker.peak).toBeLessThanOrEqual(CAP);
});

it("rejects an unsupported native scheduler before it can launch children", async () => {
  const nativeBatch = vi.fn();
  await expect(
    spawnBatch(
      { ...codeSpawner, spawnBatch: nativeBatch },
      [],
      { concurrency: 2 },
      pLimit(1),
    ),
  ).rejects.toThrow("must support the shared child limiter");
  expect(nativeBatch).not.toHaveBeenCalled();
});

it("keeps native batching available without a shared budget", async () => {
  const nativeBatch = vi.fn(async () => []);
  const requests: [] = [];
  await expect(
    spawnBatch({ ...codeSpawner, spawnBatch: nativeBatch }, requests, {
      concurrency: 2,
    }),
  ).resolves.toEqual([]);
  expect(nativeBatch).toHaveBeenCalledWith(requests, {
    concurrency: 2,
    limiter: undefined,
  });
});

describe("endpoint documentation child drain", () => {
  it("waits for each child's history writes before returning", async () => {
    const requests: Array<{ drainGraceMs?: number }> = [];
    const spawner = {
      ...codeSpawner,
      async spawn(request: { drainGraceMs?: number }) {
        requests.push(request);
        return { summary: "ok", endpointsDocumented: 1 };
      },
    } as unknown as SubagentSpawner;

    await runAppEndpointDocumentation({
      codebasePath: "/repo",
      endpointArtifactsDir: "/repo/assets/app",
      app: makeApp("app"),
      endpoints: makeEndpoints(2, "app"),
      frameworks: ["express"],
      model: "test-model",
      session: {} as unknown as SessionInfo,
      subagentSpawner: spawner,
    });

    expect(requests).toHaveLength(2);
    for (const request of requests)
      expect(request.drainGraceMs).toBeGreaterThan(0);
  });
});
