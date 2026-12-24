import type {
  LaunchOutcome,
  ScopeOperation,
  ScopeSelection,
  ScopeSnapshot,
} from "../index";

type ScopeApi = {
  reconcileScope: (input: {
    selection: ScopeSelection;
    catalog: readonly ScopeOperation[];
    previous?: unknown;
  }) => ScopeSnapshot;
  discoverOperation: (
    snapshot: ScopeSnapshot,
    operation: ScopeOperation,
    source: string,
  ) => ScopeSnapshot;
  settleScopeOperation: (
    snapshot: ScopeSnapshot,
    settlement: {
      operationId: string;
      checkId: string;
      verdict: "verified" | "denied";
    },
  ) => ScopeSnapshot;
  noChangeOutcome: (input: {
    revision: string;
    baselineRevision: string | null | undefined;
    previous?: unknown;
    reason: string;
  }) => LaunchOutcome;
};

const app = "synthetic-app";
export const scopeOperations = {
  orders: { operationId: "orders", applicationId: app, resourceId: "/orders" },
  export: { operationId: "export", applicationId: app, resourceId: "/export" },
} satisfies Record<string, ScopeOperation>;
const { orders, export: exportRoute } = scopeOperations;

/** Selection input a host builds; `baseline: "previous"` points at the settled r1 launch. */
type SelectionSpec = Omit<ScopeSelection, "version" | "baseline"> & {
  baseline: "previous" | "forged" | ScopeSelection["baseline"];
  unchanged?: string[];
};

export interface ScopeCase {
  name: string;
  selection?: SelectionSpec;
  catalog?: ScopeOperation[];
  discover?: ScopeOperation[];
  noChange?: { baselineRevision: string | null; reason: string };
  unready?: string[];
}

export const scopeCases: ScopeCase[] = [
  {
    name: "unchanged-revision",
    selection: {
      source: "change",
      revision: "r1",
      requested: [orders, exportRoute],
      accepted: [],
      exclusions: [
        { operationId: "orders", reason: "unchanged-since-baseline" },
        { operationId: "export", reason: "unchanged-since-baseline" },
      ],
      baseline: "previous",
      unchanged: ["orders", "export"],
    },
    catalog: [orders, exportRoute],
  },
  {
    name: "deleted-route",
    selection: {
      source: "change",
      revision: "r2",
      requested: [orders],
      accepted: [],
      exclusions: [
        { operationId: "orders", reason: "unchanged-since-baseline" },
      ],
      baseline: "previous",
      unchanged: ["orders"],
    },
    catalog: [orders],
  },
  {
    name: "changed-revision",
    selection: {
      source: "change",
      revision: "r2",
      requested: [orders, exportRoute],
      accepted: ["orders"],
      exclusions: [
        { operationId: "export", reason: "unchanged-since-baseline" },
      ],
      baseline: "previous",
      unchanged: [],
    },
    catalog: [orders, exportRoute],
  },
  {
    name: "forged-baseline",
    selection: {
      source: "change",
      revision: "r2",
      requested: [orders, exportRoute],
      accepted: ["orders"],
      exclusions: [
        { operationId: "export", reason: "unchanged-since-baseline" },
      ],
      baseline: "forged",
      unchanged: ["export"],
    },
    catalog: [orders, exportRoute],
  },
  {
    name: "manual-selection",
    selection: {
      source: "manual",
      revision: "r2",
      requested: [orders, exportRoute],
      accepted: ["orders"],
      exclusions: [
        { operationId: "export", reason: "not-selected-for-launch" },
      ],
      baseline: null,
    },
    catalog: [orders, exportRoute],
  },
  {
    name: "discovered-operation",
    selection: {
      source: "manual",
      revision: "r2",
      requested: [orders],
      accepted: ["orders"],
      exclusions: [],
      baseline: null,
    },
    catalog: [orders],
    discover: [exportRoute],
  },
  {
    name: "discovery-disabled",
    selection: {
      source: "manual",
      revision: "r2",
      requested: [orders],
      accepted: ["orders"],
      exclusions: [],
      baseline: null,
    },
    catalog: [orders],
  },
  {
    name: "baseline-unavailable",
    selection: {
      source: "change",
      revision: "r2",
      requested: [orders, exportRoute],
      accepted: ["orders", "export"],
      exclusions: [],
      baseline: { state: "unavailable", reason: "no-previous-successful-scan" },
    },
    catalog: [orders, exportRoute],
  },
  {
    name: "no-change",
    noChange: {
      baselineRevision: "r1",
      reason: "current-commit-matches-baseline",
    },
  },
  {
    name: "no-change-without-baseline",
    noChange: {
      baselineRevision: null,
      reason: "current-commit-matches-baseline",
    },
  },
  { name: "application-unready", unready: [app] },
];

/** The settled r1 launch every baseline case reconciles against. */
export function previousScopeSnapshot(api: ScopeApi): ScopeSnapshot {
  let snapshot = api.reconcileScope({
    selection: {
      version: 1,
      source: "manual",
      revision: "r1",
      requested: [orders, exportRoute],
      accepted: ["orders", "export"],
      exclusions: [],
      baseline: null,
    },
    catalog: [orders, exportRoute],
  });
  snapshot = api.settleScopeOperation(snapshot, {
    operationId: "orders",
    checkId: "check-r1-orders",
    verdict: "denied",
  });
  return api.settleScopeOperation(snapshot, {
    operationId: "export",
    checkId: "check-r1-export",
    verdict: "verified",
  });
}

export function selectionFor(
  spec: SelectionSpec,
  previous: ScopeSnapshot,
): ScopeSelection {
  const { unchanged = [], baseline, ...rest } = spec;
  return {
    version: 1,
    ...rest,
    baseline:
      baseline === "previous" || baseline === "forged"
        ? {
            state: "applied",
            snapshotId:
              baseline === "forged"
                ? `scope:v1:${"0".repeat(64)}`
                : previous.snapshotId,
            revision: previous.handoff.revision,
            unchanged,
          }
        : baseline,
  };
}

export function replayScopeCase(
  scenario: ScopeCase,
  api: ScopeApi,
): LaunchOutcome {
  const previous = previousScopeSnapshot(api);
  if (scenario.noChange)
    return api.noChangeOutcome({
      revision: "r1",
      baselineRevision: scenario.noChange.baselineRevision,
      previous,
      reason: scenario.noChange.reason,
    });
  if (scenario.unready)
    return {
      kind: "application-unready",
      applicationIds: scenario.unready,
      reason: "application-has-no-live-domain",
    };
  if (!scenario.selection || !scenario.catalog)
    throw new Error(`Scope case ${scenario.name} has no selection`);
  let snapshot = api.reconcileScope({
    selection: selectionFor(scenario.selection, previous),
    catalog: scenario.catalog,
    previous,
  });
  for (const operation of scenario.discover ?? [])
    snapshot = api.discoverOperation(snapshot, operation, "attack-surface");
  return { kind: "launched", snapshot };
}
