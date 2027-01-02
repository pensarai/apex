import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  readDocumentedTopology,
  reviewTopologyRecords,
} from "../tools/documentTopology";
import { topologyToMermaid } from "../tools/topologyMermaid";
import {
  diffTopology,
  type LoadedTopology,
  loadTopology,
  seedFromBaseline,
  type TopologyChangeSet,
  type TopologyRecord,
} from "../tools/topologyRecords";

/**
 * An update run re-maps a system an earlier run already mapped. It starts
 * from that run's records, is told what to re-verify, and changes the map
 * through the same tools; the change set is computed from the records after.
 */
export type ReconTrigger =
  | {
      kind: "commit";
      /** Connected repository the commits are in. */
      repository: string;
      /** e.g. "abc123..def456". */
      range: string;
      /** Paths changed in the range, relative to the repository root. */
      changedFiles: string[];
    }
  | {
      /** A re-check of the whole system, by hand or on a schedule. */
      kind: "schedule";
      /** What changed in the cloud inventory since the baseline, when one was collected. */
      cloudChanges?: string;
      /** Connected repositories, with the commit the baseline read each at; no revision when it never read one. */
      repositories?: { name: string; id?: string; revision?: string }[];
    }
  | {
      kind: "scope";
      /** Origins added to the system since the baseline. */
      addedOrigins: string[];
      /** Connected repositories added since the baseline, by name. */
      addedRepositories: string[];
    };

export interface ReconUpdate {
  /** Session root of the run whose map this run updates. */
  baselineSessionRoot: string;
  trigger: ReconTrigger;
}

/** Changes that cannot alter the attack surface: prose, images, licenses. */
const NOT_SURFACE = [
  /\.(md|mdx|rst|txt|png|jpe?g|gif|svg|ico)$/i,
  /(^|\/)(docs?|\.github\/ISSUE_TEMPLATE)\//i,
  /(^|\/)(LICENSE|CHANGELOG|AUTHORS|CODEOWNERS)(\.[a-z]+)?$/i,
];

export function isSurfaceIrrelevant(path: string): boolean {
  return NOT_SURFACE.some((p) => p.test(path));
}

/** A ref as a path: no line suffix, no leading ./, forward slashes. */
function refPath(ref: string): string | undefined {
  if (/^[a-z]+:\/\//i.test(ref)) return undefined;
  const path = ref
    .trim()
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/:[\d,-]+$/, "")
    .replace(/\/+$/, "");
  return path || undefined;
}

/**
 * Whether a changed file is what an evidence ref points at. Refs come in
 * many shapes — "infra/vpc.ts", "./services/api.py:42", "repos/backend/
 * services/api.py", a directory like "infra/" — so a file matches when one
 * path ends with the other on segment boundaries, or lies inside a cited
 * directory. Over-matching only means re-verifying a bit more.
 */
export function refCitesFile(ref: string, file: string): boolean {
  const a = refPath(ref);
  const b = refPath(file);
  if (!a || !b) return false;
  const endsWith = (long: string, short: string) =>
    long === short || long.endsWith(`/${short}`);
  if (endsWith(a, b) || endsWith(b, a)) return true;
  const dir = ref.trim().endsWith("/") || !/\.[a-z0-9]+$/i.test(a);
  return dir && (b.startsWith(`${a}/`) || b.includes(`/${a}/`));
}

const cites = (record: TopologyRecord, file: string) =>
  Array.isArray(record.evidence) &&
  record.evidence.some(
    (e) =>
      typeof e === "object" &&
      e !== null &&
      typeof (e as { ref?: unknown }).ref === "string" &&
      refCitesFile((e as { ref: string }).ref, file),
  );

export interface ChangeScope {
  components: string[];
  controls: string[];
  flows: string[];
  /** Surface-relevant changed files no record cites: possibly new components, flows, or controls. */
  unmapped: string[];
  /** Changed files that cannot alter the surface. */
  ignored: string[];
}

/** Which records a commit range touches, from the files their evidence cites. */
export function scopeCommit(
  topology: LoadedTopology,
  changedFiles: readonly string[],
): ChangeScope {
  const scope: ChangeScope = {
    components: [],
    controls: [],
    flows: [],
    unmapped: [],
    ignored: [],
  };
  const hit = new Set<string>();
  const visit = (
    records: TopologyRecord[],
    into: string[],
    label: (r: TopologyRecord) => string,
  ) => {
    for (const r of records)
      for (const file of changedFiles)
        if (!isSurfaceIrrelevant(file) && cites(r, file)) {
          hit.add(file);
          if (!into.includes(label(r))) into.push(label(r));
        }
  };
  visit(topology.components, scope.components, (r) => String(r.name));
  visit(topology.controls, scope.controls, (r) => String(r.name));
  visit(topology.flows, scope.flows, (r) => `${r.from} → ${r.to} (${r.label})`);
  for (const file of changedFiles) {
    if (isSurfaceIrrelevant(file)) scope.ignored.push(file);
    else if (!hit.has(file)) scope.unmapped.push(file);
  }
  return scope;
}

const list = (items: readonly string[]) =>
  items.length ? items.map((i) => `- ${i}`).join("\n") : "- none";

const MAX_LISTED_GAPS = 40;

/** Host plus any non-default port, so a scheme-less endpoint matches its URL form. */
function hostOf(value: string): string | undefined {
  try {
    const url = new URL(
      /^[a-z]+:\/\//i.test(value) ? value : `http://${value}`,
    );
    const port = ["", "80", "443"].includes(url.port) ? "" : `:${url.port}`;
    return url.hostname + port;
  } catch {
    return undefined;
  }
}

/** Origins whose host and port no component lists among its endpoints. */
function unmappedOrigins(
  topology: LoadedTopology,
  origins: readonly string[],
): string[] {
  const mapped = new Set(
    topology.components.flatMap((c) =>
      Array.isArray(c.endpoints)
        ? c.endpoints.map((e) => hostOf(String(e)))
        : [],
    ),
  );
  return [...new Set(origins)].filter((o) => {
    const host = hostOf(o);
    return host !== undefined && !mapped.has(host);
  });
}

function scheduleWork(
  trigger: Extract<ReconTrigger, { kind: "schedule" }>,
  topology: LoadedTopology,
  sessionRoot: string,
  origins: readonly string[],
): string {
  const repositories = trigger.repositories ?? [];
  const label = (r: { name: string; id?: string }) =>
    r.id ? `${r.name} (id ${r.id})` : r.name;
  const read = repositories.filter((r) => r.revision);
  const unread = repositories.filter((r) => !r.revision).map(label);
  const newOrigins = unmappedOrigins(topology, origins);
  const changes = [
    ...(read.length
      ? [
          `Commits since the baseline, in each connected repository it read, at the revision listed. Find what changed since that revision: git diff <revision>..HEAD when the clone has that history, otherwise clone it at that revision too (clone_repository with its id and that ref) and compare the two checkouts. Compare only when both clones succeed and come back at different paths; a clone that fails or returns the path you already have is not the baseline revision. When you cannot get it, say so in the report and review the repository's surface against the map instead. Read every change that can alter the surface, re-check the records whose evidence cites a changed file, and look in the files no record cites for components, flows, or controls that were added or removed:\n${list(read.map((r) => `${label(r)}: ${r.revision}`))}`,
        ]
      : []),
    ...(unread.length
      ? [
          `Connected repositories the baseline never read. Clone each, map it as a first run would, and connect it to the existing map:\n${list(unread)}`,
        ]
      : []),
    ...(newOrigins.length
      ? [
          `Origins no component lists among its endpoints. Map each as a first run would and connect it to the existing map:\n${list(newOrigins)}`,
        ]
      : []),
    ...(trigger.cloudChanges
      ? [`Cloud inventory changes since the baseline:\n${trigger.cloudChanges}`]
      : []),
  ];
  const gaps = reviewTopologyRecords({
    session: { rootPath: sessionRoot },
  } as Parameters<typeof reviewTopologyRecords>[0])
    .filter((i) => i.blocking)
    .map((i) => `${i.check}: ${i.subject}`)
    .sort();
  const shownGaps = gaps.slice(0, MAX_LISTED_GAPS);
  if (gaps.length > shownGaps.length)
    shownGaps.push(
      `and ${gaps.length - shownGaps.length} more; review_topology lists them all`,
    );
  const hosts = topology.components
    .filter(
      (c) =>
        c.exposure === "public" &&
        Array.isArray(c.endpoints) &&
        c.endpoints.length,
    )
    .map((c) => `${c.name}: ${(c.endpoints as string[]).join(", ")}`);
  return `Trigger: a re-check of the whole system. Go deepest on what changed since the baseline, then use the rest of the run to make the map better.

1. WHAT CHANGED. ${
    changes.length
      ? `Work through each change below in depth: update the records whose facts it changes, document what it adds with its flows, controls, and threats, and retire what it removes with evidence. Changes in several places are independent work to hand to workers.

${changes.join("\n\n")}`
      : "Nothing is recorded as changed since the baseline: no connected repositories to compare, no origins the map does not cover, and no cloud inventory changes. Spend the run on the steps below."
  }

2. GAPS THE BASELINE LEFT. review_topology reports these on the map as it stands; resolve each:
${list(shownGaps)}

3. IMPROVE THE MAP. With what remains, deepen the map where it is thin, reading the source behind each record: user flows and components with few or generic threats, controls recorded without their gaps, business logic and what is at stake left generic, trust assumptions nobody traced to code. When little or nothing changed, this is the run: leave the map better than you found it.

4. REACHABILITY. Re-check every public component at its endpoints with unauthenticated GET or HEAD requests and update what differs (headers, technology, exposure); retire a component whose host no longer resolves or answers:
${list(hosts)}`;
}

/** The prompt section for an update run; the session must already be seeded. */
export function buildUpdateBrief(
  update: ReconUpdate,
  sessionRoot: string,
  origins: readonly string[] = [],
): string {
  const topology = loadTopology(sessionRoot);
  const mermaid = topologyToMermaid(readDocumentedTopology(sessionRoot));
  const counts = `${topology.boundaries.length} boundaries, ${topology.components.length} components, ${topology.flows.length} flows, ${topology.controls.length} controls`;
  const excluded = topology.excluded ?? [];
  const excludedBlock = excluded.length
    ? `\nExcluded from the map and from testing (do not re-add):\n${list(excluded.map((e) => `${e.kind}: ${e.record.name ?? e.record.title ?? `${e.record.from} → ${e.record.to}`}`))}\n`
    : "";
  let work: string;
  if (update.trigger.kind === "commit") {
    const scope = scopeCommit(topology, update.trigger.changedFiles);
    work = `Trigger: new commits ${update.trigger.range} in the connected repository "${update.trigger.repository}". Clone it and read the changed files below at the new revision (when the clone has history, git diff ${update.trigger.range} shows each change).

Records whose evidence cites a changed file. A shared file (compose, a router, IaC) is cited by many records and most will be unaffected; check each against the diff and change only those whose facts the diff changes:
Components:
${list(scope.components)}
Controls:
${list(scope.controls)}
Flows:
${list(scope.flows)}

Changed files no record cites — read each for components, flows, or controls that were added or removed:
${list(scope.unmapped)}

Re-check reachability only where these changes affect it; the rest of the map stands.`;
  } else if (update.trigger.kind === "scope") {
    work = `Trigger: the system's scope grew. Map what was added as a first run would — probe each new origin, clone each new repository, and document its boundaries, components, flows, controls, and threats with evidence — and connect it to the existing map: the identity providers, datastores, edges, and third parties it shares with what is already documented.

New origins:
${list(update.trigger.addedOrigins)}
New repositories:
${list(update.trigger.addedRepositories)}

Change an existing record only when the new scope changes its facts (a component now also serves a new origin, a control now also covers it).`;
  } else {
    work = scheduleWork(update.trigger, topology, sessionRoot, origins);
  }
  return `## Update run
This session starts from the map an earlier run produced (${counts}); every record in it is already documented. Bring the map up to date with the system as it is now — do not rebuild it. The diagram shows the map's structure; read a record's full fields (what is at stake, controls, threats) with get_topology and get_topology_record when they are offered.

Current map:
\`\`\`mermaid
${mermaid}\`\`\`
${excludedBlock}
${work}

Rules for an update:
- To change a record, call update_record with only the fields that changed and evidence for the change. Every other field stays exactly as written.
- Never rewrite a record only to rephrase it or reformat its endpoints. Change a record when the system changed or when you fill a gap in it with new evidence; the change set lists both.
- To rename a record, document it under the new name with renameFrom so it keeps its identity.
- Document what is new with document_*, as usual, with its flows, controls, and threats.
- Threats follow the change: threat-model a new component, update or retire the threats a change opens, closes, or alters, add the threats the map is missing, and leave correct ones alone.
- Remove something only with retire_record and evidence that it is gone. Never retire a record because you did not look at it again.
- Asserted records (evidence tagged asserted, with assertedBy) came from a person, an integration or another agent such as a pentest, and are not yet verified. Refine them with more evidence, but never silently overwrite or retire one. When what you find contradicts an asserted claim, leave the claim as written and record the conflict with update_record's conflicts field.
- Excluded records are out of the map and out of testing. Never probe, document, or threat-model one, and never re-add it under a new name or id.
- Leave everything else untouched; records you do not revisit stay as they are.
- Finish as usual: review_topology, then create_attack_surface_report.`;
}

export interface UpdateStart {
  brief: string;
  /** Set when there is nothing for the agent to do. */
  skip?: string;
}

/** Seed the session from the baseline and decide what the agent is told. */
export function startUpdate(
  update: ReconUpdate,
  sessionRoot: string,
  hasClientArtifacts = false,
  origins: readonly string[] = [],
): UpdateStart {
  seedFromBaseline(sessionRoot, update.baselineSessionRoot);
  if (update.trigger.kind === "commit" && !hasClientArtifacts) {
    const scope = scopeCommit(
      loadTopology(sessionRoot),
      update.trigger.changedFiles,
    );
    if (
      !scope.components.length &&
      !scope.controls.length &&
      !scope.flows.length &&
      !scope.unmapped.length
    )
      return {
        brief: "",
        skip: `No surface-relevant change in ${update.trigger.range}: ${scope.ignored.length} file(s), none that can alter the attack surface.`,
      };
  }
  return { brief: buildUpdateBrief(update, sessionRoot, origins) };
}

/** Write the change set and the updated diagram beside the session's results. */
export function finishUpdate(
  update: ReconUpdate,
  sessionRoot: string,
  sessionId: string,
): { changeSet: TopologyChangeSet; changesPath: string } {
  const changeSet = diffTopology(
    update.baselineSessionRoot,
    sessionRoot,
    sessionId,
  );
  const changesPath = join(sessionRoot, "topology-changes.json");
  writeFileSync(changesPath, JSON.stringify(changeSet, null, 2));
  writeFileSync(
    join(sessionRoot, "topology.mmd"),
    topologyToMermaid(readDocumentedTopology(sessionRoot), { controls: true }),
  );
  return { changeSet, changesPath };
}
