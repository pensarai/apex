export function injectSharedServiceOutage(failedRestores: number) {
  const unavailable = new Error("Synthetic shared service unavailable");
  let down = true;
  let restores = 0;
  return {
    unavailable,
    use() {
      if (down) throw unavailable;
    },
    restore() {
      if (++restores <= failedRestores) throw unavailable;
      down = false;
    },
  };
}

export function observeParentChecks(ids: readonly string[]) {
  const open = new Set(ids);
  const starts: string[] = [];
  const settlements: string[] = [];
  const leaseReleases: string[] = [];
  let restores = 0;
  return {
    start: (id: string) => starts.push(id),
    restore: () => ++restores,
    settle: (id: string) => settlements.push(id),
    complete: (id: string) => open.delete(id),
    release: (id: string) => leaseReleases.push(id),
    snapshot: () => ({
      starts: [...starts],
      restores,
      unsettledChecks: [...open],
      settlements: [...settlements],
      leaseReleases: [...leaseReleases],
    }),
  };
}
