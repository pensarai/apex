import type { BrowserBackend, ObservingBrowserBackend } from "./backends/types";
import { observedHostsEnabled, recordObservedRequests } from "./observedHosts";
import { resolverSessionFromCtx } from "./scopeGuard";
import type { ToolContext } from "./types";

/**
 * Records the hosts in-scope pages call while the agent drives the browser.
 * Requests made during `evaluate` run the agent's own script, so they are
 * drained and dropped rather than recorded.
 */
export function withObservedHosts(
  backend: BrowserBackend,
  ctx: ToolContext,
): BrowserBackend {
  if (!canObserveRequests(backend) || !observedHostsEnabled(ctx))
    return backend;
  const drain = backend.drainObservedRequests.bind(backend);

  let started: Promise<unknown> | undefined;
  async function observed<T>(
    operation: () => Promise<T>,
    record = true,
  ): Promise<T> {
    // The first drain starts the recording; it has nothing to report yet.
    started ??= drain().catch(() => []);
    await started;
    try {
      return await operation();
    } finally {
      const requests = await drain().catch(() => []);
      if (record)
        recordObservedRequests(requests, ctx, resolverSessionFromCtx(ctx));
    }
  }

  return {
    navigate: (url) => observed(() => backend.navigate(url)),
    snapshot: () => observed(() => backend.snapshot()),
    screenshot: (o) => observed(() => backend.screenshot(o)),
    click: (o) => observed(() => backend.click(o)),
    fill: (o) => observed(() => backend.fill(o)),
    evaluate: (o) => observed(() => backend.evaluate(o), false),
    console: () => observed(() => backend.console()),
    getCookies: (o) => backend.getCookies(o),
  };
}

export function canObserveRequests(
  backend: BrowserBackend,
): backend is ObservingBrowserBackend {
  return "drainObservedRequests" in backend;
}
