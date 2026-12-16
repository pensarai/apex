import { context } from "@opentelemetry/api";

/**
 * Run tasks with bounded concurrency.
 * Returns an array of results in the same order as items.
 * Failed tasks produce null in the results array.
 *
 * When abortSignal fires, no NEW tasks are launched, but all
 * currently-running tasks are awaited to completion. This prevents
 * orphaned promises where agents finish their work but persistence
 * (saveSubagentData, manifest updates) never executes.
 *
 * Each task runs under the OTel context active when this helper was called —
 * the `new Promise` executor and `.finally()` continuations don't carry it on
 * their own, so spans created inside `fn` would otherwise detach from the
 * caller's trace. Route agent fan-out through here so context propagates.
 */
export async function runWithBoundedConcurrency<T, R>(
  items: T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
  abortSignal?: AbortSignal,
): Promise<(R | null)[]> {
  const results: (R | null)[] = new Array(items.length).fill(null);
  const parentContext = context.active();
  let nextIdx = 0;
  let completed = 0;

  await new Promise<void>((resolve) => {
    if (items.length === 0) {
      resolve();
      return;
    }

    let active = 0;

    function canLaunchMore(): boolean {
      return (
        active < concurrency && nextIdx < items.length && !abortSignal?.aborted
      );
    }

    function next() {
      // Resolve when all launched tasks have completed and no more can start.
      // After abort, this waits for in-flight tasks instead of resolving early.
      if (completed >= nextIdx && !canLaunchMore()) {
        resolve();
        return;
      }

      while (canLaunchMore()) {
        const idx = nextIdx++;
        active++;

        let task: Promise<R>;
        try {
          task = Promise.resolve(
            context.with(parentContext, () => fn(items[idx]!, idx)),
          );
        } catch (err) {
          task = Promise.reject(err);
        }

        task
          .then((r) => {
            results[idx] = r;
          })
          .catch(() => {
            results[idx] = null;
          })
          .finally(() => {
            active--;
            completed++;
            next();
          });
      }
    }

    next();
  });

  return results;
}
