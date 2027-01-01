import { tool } from "ai";
import { z } from "zod";
import { isSandboxed } from "./backends/resolve";
import {
  duplicateControls,
  duplicatePairs,
  likelyDuplicates,
  UNDISTINGUISHED_ACCOUNT,
} from "./topologyDuplicates";
import type { MermaidTopology } from "./topologyMermaid";
import {
  attackPathFields,
  BOUNDARY_KINDS,
  boundaryFields,
  COMPONENT_KINDS,
  CONTROL_KINDS,
  componentFields,
  controlFields,
  controlStateSchema,
  evidenceSchema,
  flowFields,
  flowKey,
  loadTopology,
  newRecordId,
  type RecordKind,
  readClientArtifacts,
  THREAT_ACTORS,
  THREAT_CATEGORIES,
  type TopologyRecord,
  threatActorSchema,
  threatFields,
  writeRecord,
} from "./topologyRecords";
import { resourcesIn, routesLeftOff, routesUnlisted } from "./topologyRoutes";
import type { ToolContext } from "./types";

/**
 * The topology tools record the system behind one or more origins:
 * boundaries contain components, flows connect components, and controls
 * apply to boundaries and components. They record facts only — pentest
 * agents form their own hypotheses from this map with live access.
 *
 * A component's threat model is composed rather than written as prose: the
 * agent records what is at stake and what the component trusts, and the
 * consumer derives reachability and controls from the graph.
 *
 * Every record carries evidence, because most of a system's interior is not
 * reachable from the origin: datastores behind a VPC are known from source or
 * a cloud API, not from a live probe, and the consumer renders the difference.
 *
 * Records are session artifacts under `topology/`. A later call for the same
 * name supersedes an earlier one.
 */

const COLLECTION = {
  boundary: "boundaries",
  component: "components",
  control: "controls",
} as const;

/** Active records of a kind by lower-cased current name, so references can be checked. */
function documented(
  ctx: ToolContext,
  kind: "boundary" | "component" | "control",
): Map<string, TopologyRecord> {
  return new Map(
    loadTopology(ctx.session.rootPath)[COLLECTION[kind]].map((r) => [
      String(r.name).toLowerCase(),
      r,
    ]),
  );
}

/** A re-document keeps who asserted a record, the assertion's own evidence, and any recorded conflicts. */
function keepAssertion(
  previous: TopologyRecord | undefined,
  evidence: unknown[],
): { assertedBy?: unknown; conflicts?: unknown; evidence: unknown[] } {
  const conflicts = previous?.conflicts
    ? { conflicts: previous.conflicts }
    : {};
  if (!previous?.assertedBy) return { ...conflicts, evidence };
  const prior = Array.isArray(previous.evidence) ? previous.evidence : [];
  const asserted = prior.filter(
    (e) => (e as { source?: string }).source === "asserted",
  );
  return {
    ...conflicts,
    assertedBy: previous.assertedBy,
    evidence: [...asserted, ...evidence],
  };
}

/** A record tool refused a write. `rejection` is what the tool returned: `error`, `message` and any detail. */
export class RecordRejection extends Error {
  constructor(readonly rejection: Record<string, unknown>) {
    super(`${String(rejection.error)}: ${String(rejection.message)}`);
    this.name = "RecordRejection";
  }
}

/** Throws a `success: false` result, so the model, the transcript and the call log all see a failed call. */
function failOnRejection<T extends { execute?: unknown }>(recordTool: T): T {
  const execute = recordTool.execute as
    | ((...args: unknown[]) => unknown)
    | undefined;
  if (!execute) return recordTool;
  return {
    ...recordTool,
    execute: async (...args: unknown[]) => {
      const result = (await execute(...args)) as Record<string, unknown>;
      if (result?.success === false) throw new RecordRejection(result);
      return result;
    },
  };
}

const recordTool = ((definition: Parameters<typeof tool>[0]) =>
  failOnRejection(tool(definition))) as typeof tool;

const excludedError = (what: string) => ({
  success: false,
  error: "excluded",
  message: `The ${what} is excluded from the map and from testing. Do not document it again, under this name or another.`,
});

/** Bookkeeping and identity fields an asserted record does not protect. */
const UNPROTECTED = new Set([
  "id",
  "name",
  "evidence",
  "assertedBy",
  "status",
  "retiredReason",
  "conflicts",
  "agentFields",
  "recordedAt",
  "recordedSeq",
  "sessionId",
  "distinctFrom",
]);

/** A name field and the ids it resolves to move together. */
const ID_OF: Record<string, string> = {
  parent: "parentId",
  boundary: "boundaryId",
  usedBy: "usedByIds",
  from: "fromId",
  to: "toId",
  appliesTo: "appliesToIds",
  component: "componentId",
  controls: "controlIds",
};

const show = (v: unknown) => JSON.stringify(v)?.slice(0, 120);

/**
 * A record someone asserted keeps its asserted values: where the agent's write
 * differs, the asserted value stays and the disagreement goes to `conflicts`.
 * Fields the agent adds, and its evidence, are unrestricted.
 */
function guardAsserted(
  previous: TopologyRecord | undefined,
  next: TopologyRecord,
): TopologyRecord {
  if (!previous?.assertedBy) return next;
  const out: TopologyRecord = { ...next };
  const found: string[] = [];
  const list = (v: unknown) => (Array.isArray(v) ? v : []);
  // Fields recon added earlier are its own observations, not part of the assertion.
  const agentFields = new Set<string>(list(previous.agentFields).map(String));
  // Endpoints are a set of complete strings: order does not matter, a different scheme or query does.
  const canon = (key: string, v: unknown) =>
    JSON.stringify(
      key === "endpoints" && Array.isArray(v)
        ? [...new Set(v.map((e) => String(e).trim()))].sort()
        : v,
    );
  for (const [key, was] of Object.entries(previous)) {
    if (UNPROTECTED.has(key)) continue;
    const now = next[key];
    if (agentFields.has(key)) {
      // Recon's own observation: a new value replaces it, an omitted one leaves it.
      if (now === undefined) out[key] = was;
      continue;
    }
    if (canon(key, now) === canon(key, was)) continue;
    // A reference that differs only in case is the same record: keep the asserted spelling and the resolved id.
    if (
      ID_OF[key] &&
      canon(key, now)?.toLowerCase() === canon(key, was)?.toLowerCase()
    ) {
      out[key] = was;
      continue;
    }
    out[key] = was;
    const idKey = ID_OF[key];
    if (idKey && previous[idKey] === undefined) delete out[idKey];
    else if (idKey) out[idKey] = previous[idKey];
    if (now !== undefined)
      found.push(`${key}: asserted ${show(was)}; recon found ${show(now)}`);
  }
  for (const [key, now] of Object.entries(out))
    if (now !== undefined && !(key in previous) && !UNPROTECTED.has(key))
      agentFields.add(key);
  const all = [
    ...new Set([
      ...list(previous.conflicts),
      ...list(next.conflicts),
      ...found,
    ]),
  ];
  return {
    ...out,
    ...(all.length ? { conflicts: all } : {}),
    ...(agentFields.size ? { agentFields: [...agentFields] } : {}),
  };
}

/** Recon never drops an asserted record: the attempt is kept on it as a conflict instead. */
function refuseAsserted(
  ctx: ToolContext,
  kind: RecordKind,
  key: string,
  record: TopologyRecord,
  attempt: string,
  evidence: unknown[] = [],
) {
  const prior = Array.isArray(record.conflicts) ? record.conflicts : [];
  const prev = Array.isArray(record.evidence) ? record.evidence : [];
  writeRecord(ctx.session.rootPath, ctx.session.id, kind, key, {
    ...record,
    conflicts: [...new Set([...prior, attempt])],
    evidence: [...prev, ...evidence],
  });
  return {
    success: false,
    error: "asserted",
    message: `This ${kind} was asserted by ${String((record.assertedBy as { name?: unknown } | undefined)?.name ?? "a person, an integration or another agent")} and recon cannot drop it. The attempt is recorded as a conflict on it.`,
  };
}

function save(
  ctx: ToolContext,
  kind: RecordKind,
  key: string,
  record: TopologyRecord,
  previous?: TopologyRecord,
): string {
  return writeRecord(ctx.session.rootPath, ctx.session.id, kind, key, {
    ...guardAsserted(previous, record),
    // A verdict is about the record as it was checked.
    check: undefined,
    createdBy:
      previous?.createdBy ??
      previous?.sessionId ??
      ctx.subagentId ??
      ctx.session.id,
  });
}

/**
 * Refuses a boundary or component write that looks like an excluded record, whoever writes it.
 * It only answers for lookalikes the write creates, not ones `original` (the record being updated or renamed) already had,
 * and it ignores the writer's `distinctFrom`.
 */
function refuseExcludedLookalike(
  ctx: ToolContext,
  kind: "boundary" | "component",
  name: string,
  candidate: Record<string, unknown>,
  original: TopologyRecord | undefined,
): Record<string, unknown> | undefined {
  const excludedOfKind = (loadTopology(ctx.session.rootPath).excluded ?? [])
    .filter((e) => e.kind === kind)
    .map((e) => e.record);
  const already = new Set(
    original
      ? likelyDuplicates(
          kind,
          { ...original, distinctFrom: undefined },
          excludedOfKind,
        )
          .filter((m) => m.reason !== UNDISTINGUISHED_ACCOUNT)
          .map((m) => m.record.id)
      : [],
  );
  const lookalike = likelyDuplicates(
    kind,
    { ...candidate, id: "", distinctFrom: undefined },
    excludedOfKind,
  ).find(
    (m) => m.reason !== UNDISTINGUISHED_ACCOUNT && !already.has(m.record.id),
  );
  return lookalike
    ? excludedError(
        `${kind} "${lookalike.record.name}" (${lookalike.reason}), which "${name}" looks like`,
      )
    : undefined;
}

/**
 * The id a boundary, component, or control write takes: the record named
 * `renameFrom` (a rename keeps identity), else the record already holding
 * `name`, else a new id. Refuses a rename onto a name another record holds.
 */
function identify(
  ctx: ToolContext,
  kind: "boundary" | "component" | "control",
  name: string,
  renameFrom: string | undefined,
  candidate?: Record<string, unknown>,
):
  | { id: string; previous?: TopologyRecord }
  | { error: Record<string, unknown> } {
  const known = documented(ctx, kind);
  const current = known.get(name.toLowerCase());
  const excluded = loadTopology(ctx.session.rootPath).excluded?.find(
    (e) =>
      e.kind === kind &&
      String(e.record.name).toLowerCase() === name.toLowerCase(),
  );
  if (excluded) return { error: excludedError(`${kind} "${name}"`) };
  if (candidate && kind !== "control") {
    const refused = refuseExcludedLookalike(
      ctx,
      kind,
      name,
      candidate,
      known.get((renameFrom ?? name).toLowerCase()),
    );
    if (refused) return { error: refused };
  }
  if (!renameFrom && current) return { id: current.id, previous: current };
  if (!renameFrom) {
    // A new boundary or component that looks like one already documented —
    // often a parallel worker naming the same thing its own way.
    if (candidate && kind !== "control") {
      const matches = likelyDuplicates(kind, { ...candidate, id: "" }, [
        ...known.values(),
      ]);
      if (matches.length)
        return {
          error: {
            success: false,
            error: "possible_duplicate",
            message: `This ${kind} looks like one already documented: ${matches
              .map((m) => `"${m.record.name}" (${m.reason})`)
              .join(
                "; ",
              )}. If it is the same thing, document it under that exact name to update it. If it is different, call again with distinctFrom naming it.`,
            existing: matches.map((m) => m.record.name),
          },
        };
    }
    return { id: newRecordId(kind) };
  }
  const original = known.get(renameFrom.toLowerCase());
  if (!original)
    return {
      error: unknownReference(
        kind,
        renameFrom,
        known.keys(),
        "renameFrom must be the exact current name of a documented record.",
      ),
    };
  if (current && current.id !== original.id)
    return {
      error: {
        success: false,
        error: "name_taken",
        message: `Another ${kind} is already named "${name}". Retire or rename it first.`,
      },
    };
  return { id: original.id, previous: original };
}

const renameFromSchema = z
  .string()
  .optional()
  .describe(
    "Only to rename: the record's exact current name. It keeps its identity, and everything that references it follows the new name.",
  );

const distinctFromSchema = z
  .array(z.string())
  .optional()
  .describe(
    "Names of documented records this one resembles but is not — only after a possible_duplicate error, when they really are different things.",
  );

function unknownReference(
  what: string,
  name: string,
  known: Iterable<string>,
  fix: string,
) {
  const names = [...known];
  return {
    success: false,
    error: `unknown_${what}`,
    message: `No ${what} named "${name}" has been documented. ${fix}${
      names.length ? ` Documented: ${names.join(", ")}.` : ""
    }`,
  };
}

/** First name in `names` that `known` lacks, or undefined. */
function firstMissing(
  names: readonly string[],
  known: { has(name: string): boolean },
) {
  return names.find((name) => !known.has(name.toLowerCase()));
}

const toolCallDescription = z
  .string()
  .describe(
    "A concise, human-readable description of what this tool call is doing",
  );

export function documentBoundary(ctx: ToolContext) {
  return recordTool({
    description: `Document a boundary that contains components: an edge network (CDN, Cloudflare), a cloud account, a region, a VPC, a subnet tier, the set of third-party services the system relies on, or the user devices its distributed clients run on (user-device: whoever holds the device controls the client).

Record the rules that govern it with document_control. Nest boundaries with \`parent\` — e.g. subnet → VPC → region → cloud account. Document a parent before its children.

Call again with the same name to update a boundary.`,
    inputSchema: z.object({
      ...boundaryFields,
      renameFrom: renameFromSchema,
      distinctFrom: distinctFromSchema,
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const boundaries = documented(ctx, "boundary");
      const parent = input.parent
        ? boundaries.get(input.parent.toLowerCase())
        : undefined;
      if (input.parent && !parent)
        return unknownReference(
          "boundary",
          input.parent,
          boundaries.keys(),
          "Document the parent boundary first.",
        );
      const identity = identify(
        ctx,
        "boundary",
        input.name,
        input.renameFrom,
        input,
      );
      if ("error" in identity) return identity.error;
      const { toolCallDescription: _, renameFrom: __, ...record } = input;
      const filepath = save(
        ctx,
        "boundary",
        input.name,
        {
          ...record,
          ...keepAssertion(identity.previous, input.evidence),
          id: identity.id,
          ...(parent ? { parentId: parent.id } : {}),
        },
        identity.previous,
      );
      return {
        success: true,
        id: identity.id,
        name: input.name,
        kind: input.kind,
        parent: input.parent,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Boundary '${input.name}' documented`,
      };
    },
  });
}

/** The artifact reference is a closed set: only ids of this run's client artifacts are accepted. */
function componentFieldsFor(ctx: ToolContext) {
  const { artifact, ...rest } = componentFields;
  const ids = readClientArtifacts(ctx.session.rootPath).map((a) => a.id);
  // Without client artifacts the field is absent from the schema, so a stray reference is dropped.
  if (!ids.length) return rest as typeof componentFields;
  const [first, ...others] = ids;
  return {
    ...rest,
    artifact: z
      .object({
        id: z.enum([first as string, ...others]),
        name: z.string().optional(),
        platform: z.enum(["android", "ios"]).optional(),
      })
      .optional()
      .describe(artifact.description ?? ""),
  };
}

export function documentComponent(ctx: ToolContext) {
  return recordTool({
    description: `Document a component of the system on an attack path: an application users or attackers reach, or anything applications are reached through or that attacker-influenced data flows into — entry points (CDN distributions, load balancers, API gateways, function URLs, MQTT endpoints), databases, caches, queues, object stores, brokers, shared workers, identity providers, LLM providers, SaaS. Supporting infrastructure nothing attacker-influenced flows into (secret stores, key management, deploy roles, alerting, log forwarding, housekeeping jobs) is not a component.

A client is software the organization distributes that runs on users' devices — a mobile or desktop app, a browser extension, a CLI. Document it in a user-device boundary: anyone can obtain and inspect it, so what it ships (hosts, keys, flags) is public, and its own controls (transport security, exported components, deep-link handling, embedded secrets) belong on it. Its endpoints are the URL schemes and app links it handles; connect it with flows to the components it calls. A web frontend served by an application is part of that application, not a client.

Document components even when they are not reachable from the origin — a database in a private subnet is part of the surface. Its evidence will then be 'source' (IaC, config, code) or 'inferred', not 'observed'.

Every component gets a threat model. Record what is at stake and what the component trusts here; its reachability and controls come from the rest of the graph, and its threats from document_threat. Applications also record their business logic.

Call again with the same name to update a component — never create a second record for the same thing.`,
    inputSchema: z.object({
      ...componentFieldsFor(ctx),
      renameFrom: renameFromSchema,
      distinctFrom: distinctFromSchema,
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const boundaries = documented(ctx, "boundary");
      const boundary = boundaries.get(input.boundary.toLowerCase());
      if (!boundary)
        return unknownReference(
          "boundary",
          input.boundary,
          boundaries.keys(),
          "Document it with document_boundary first.",
        );
      const applications = new Map(
        [...documented(ctx, "component")].filter(
          ([, record]) => record.kind === "application",
        ),
      );
      if (input.usedBy?.length) {
        const missing = firstMissing(input.usedBy, applications);
        if (missing)
          return unknownReference(
            "application",
            missing,
            applications.keys(),
            "Document the application with document_component (kind: application) first, or use its exact name.",
          );
      }
      const identity = identify(
        ctx,
        "component",
        input.name,
        input.renameFrom,
        input,
      );
      if ("error" in identity) return identity.error;
      const { toolCallDescription: _, renameFrom: __, ...record } = input;
      const filepath = save(
        ctx,
        "component",
        input.name,
        {
          ...record,
          ...keepAssertion(identity.previous, input.evidence),
          repository: input.repository ?? identity.previous?.repository,
          artifact: input.artifact ?? identity.previous?.artifact,
          id: identity.id,
          boundaryId: boundary.id,
          ...(input.usedBy
            ? {
                usedByIds: input.usedBy.map(
                  (n) =>
                    (applications.get(n.toLowerCase()) as TopologyRecord).id,
                ),
              }
            : {}),
        },
        identity.previous,
      );
      return {
        success: true,
        id: identity.id,
        name: input.name,
        kind: input.kind,
        boundary: input.boundary,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Component '${input.name}' documented`,
      };
    },
  });
}

export function documentFlow(ctx: ToolContext) {
  return recordTool({
    description: `Document how traffic or data moves between two documented components: e.g. CDN → web app, web app → database, worker → queue, sandbox → egress proxy.

\`from\` and \`to\` are exact component names. Call again with the same from/to/label to update a flow.`,
    inputSchema: z.object({
      ...flowFields,
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const components = documented(ctx, "component");
      const missing = firstMissing([input.from, input.to], components);
      if (missing)
        return unknownReference(
          "component",
          missing,
          components.keys(),
          "Document it with document_component first.",
        );
      const fromId = (
        components.get(input.from.toLowerCase()) as TopologyRecord
      ).id;
      const toId = (components.get(input.to.toLowerCase()) as TopologyRecord)
        .id;
      const key = flowKey(fromId, toId, input.label);
      // Flows recorded before ids carry names only; resolve those by name.
      const idOf = (name: unknown, id: unknown) =>
        typeof id === "string"
          ? id
          : (components.get(String(name).toLowerCase())?.id ?? "");
      const existing = loadTopology(ctx.session.rootPath).flows.find(
        (f) =>
          flowKey(idOf(f.from, f.fromId), idOf(f.to, f.toId), f.label) === key,
      );
      const excludedFlow = loadTopology(ctx.session.rootPath).excluded?.some(
        (e) =>
          e.kind === "flow" &&
          flowKey(
            idOf(e.record.from, e.record.fromId),
            idOf(e.record.to, e.record.toId),
            e.record.label,
          ) === key,
      );
      if (excludedFlow)
        return excludedError(
          `flow "${input.from}" to "${input.to}" (${input.label})`,
        );
      const { toolCallDescription: _, ...record } = input;
      const filepath = save(
        ctx,
        "flow",
        `${input.from}__${input.to}__${input.label}`,
        {
          ...record,
          ...keepAssertion(existing, input.evidence),
          id: existing?.id ?? newRecordId("flow"),
          from: components.get(input.from.toLowerCase())?.name,
          to: components.get(input.to.toLowerCase())?.name,
          fromId,
          toId,
        },
        existing,
      );
      return {
        success: true,
        from: input.from,
        to: input.to,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Flow '${input.from}' → '${input.to}' documented`,
      };
    },
  });
}

export function documentControl(ctx: ToolContext) {
  return recordTool({
    description: `Document a security control and the layer it protects: a WAF on a distribution, a security group on a subnet tier, an IP allowlist on a route, authentication on an application, tenant isolation in application code, an AUTH token on a cache, an IAM policy on a credential, encryption of stored secrets.

Analyze every layer — edge, account, VPC, subnet, application, datastore, credential — and record what is enforced there. Be concrete about what the control protects and, critically, its gaps: where it does not apply, what an attacker could route around, or what it trusts. A control's gaps are the most valuable context a pentest agent receives.

\`appliesTo\` names the documented boundaries and components the control is enforced on. Call again with the same name to update a control.`,
    inputSchema: z.object({
      ...controlFields,
      renameFrom: renameFromSchema,
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const layers = new Map([
        ...documented(ctx, "boundary"),
        ...documented(ctx, "component"),
      ]);
      const missing = firstMissing(input.appliesTo, layers);
      if (missing)
        return unknownReference(
          "layer",
          missing,
          layers.keys(),
          "Document it with document_boundary or document_component first.",
        );
      const identity = identify(ctx, "control", input.name, input.renameFrom);
      if ("error" in identity) return identity.error;
      const { toolCallDescription: _, renameFrom: __, ...record } = input;
      const filepath = save(
        ctx,
        "control",
        input.name,
        {
          ...record,
          ...keepAssertion(identity.previous, input.evidence),
          id: identity.id,
          appliesTo: input.appliesTo.map((n) =>
            String((layers.get(n.toLowerCase()) as TopologyRecord).name),
          ),
          appliesToIds: input.appliesTo.map(
            (n) => (layers.get(n.toLowerCase()) as TopologyRecord).id,
          ),
        },
        identity.previous,
      );
      return {
        success: true,
        id: identity.id,
        name: input.name,
        kind: input.kind,
        appliesTo: input.appliesTo,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Control '${input.name}' documented`,
      };
    },
  });
}

/** Third-party services the system relies on but cannot be attacked through directly. */
const UNTHREATENED_KINDS = new Set([
  "saas",
  "identity-provider",
  "llm-provider",
]);

export function documentThreat(ctx: ToolContext) {
  return recordTool({
    description: `Document one threat to a component: a way this system could be attacked through it. A threat is a hypothesis for the pentest to test, not a finding: record it when it is plausible from the map and the source, without having proven it, and say what it assumes. A component's threat model is the set of its threats, together with what is at stake, what it trusts, how it is reached, and its controls.

Name the attacker's starting privilege, the control it should encounter, and the outcome beyond that privilege. A confirmation must distinguish the attack from normal authorized behavior. For example, an approved bump to a pinned dependency proves that the dependency runs; a supply-chain threat needs a path for an attacker to bypass that pin, review, or release authority. Keep expected access and deployment behavior in the component's trust assumptions when that is all the evidence shows.

Work from who the attacker is and what they are after: for the actor you name, the path from where they start to the component, through the boundaries on the way, and the assumption each boundary rests on. Use what the map shows — trust assumptions, the gaps in the controls on the component and on the layers around it, the flows that reach it and the ones it makes, and what it holds — and document each threat that plausibly applies. A boundary that looks sound is still a threat to record, with controlState holds: the assumption that it holds is what gets tested. Write each one for this system specifically: who acts, through which entry point and flow, using which trust assumption or control gap, and what they get. A generic threat ("SQL injection is possible") is not a threat model.

A pentest agent takes each threat as an objective and tests it live, so make it testable: the exact place the attack starts, the steps, and how to confirm it. A threat a tester cannot act on is not finished.

Document the same title on the same component again to update it.`,
    inputSchema: z.object({
      ...threatFields,
      actor: threatActorSchema,
      controlState: controlStateSchema,
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const components = documented(ctx, "component");
      const component = components.get(input.component.toLowerCase());
      if (!component)
        return unknownReference(
          "component",
          input.component,
          components.keys(),
          "Document the component first, or use its exact name.",
        );
      const controls = documented(ctx, "control");
      const missing = firstMissing(input.controls ?? [], controls);
      if (missing)
        return unknownReference(
          "control",
          missing,
          controls.keys(),
          "Document the control with document_control first, or use its exact name.",
        );
      const existing = loadTopology(ctx.session.rootPath).threats.find(
        (t) =>
          (t.componentId === component.id ||
            String(t.component).toLowerCase() ===
              String(component.name).toLowerCase()) &&
          String(t.title).toLowerCase() === input.title.toLowerCase(),
      );
      const excludedThreat = loadTopology(ctx.session.rootPath).excluded?.some(
        (e) =>
          e.kind === "threat" &&
          (e.record.componentId === component.id ||
            String(e.record.component).toLowerCase() ===
              String(component.name).toLowerCase()) &&
          String(e.record.title).toLowerCase() === input.title.toLowerCase(),
      );
      if (excludedThreat)
        return excludedError(`threat "${input.title}" on "${component.name}"`);
      const { toolCallDescription: _, ...record } = input;
      const id = String(existing?.id ?? newRecordId("threat"));
      const filepath = save(
        ctx,
        "threat",
        `${component.name}__${input.title}`,
        {
          ...record,
          ...keepAssertion(existing, input.evidence),
          id,
          component: component.name,
          componentId: component.id,
          ...(input.controls
            ? {
                controls: input.controls.map((n) =>
                  String(
                    (controls.get(n.toLowerCase()) as TopologyRecord).name,
                  ),
                ),
                controlIds: input.controls.map(
                  (n) => (controls.get(n.toLowerCase()) as TopologyRecord).id,
                ),
              }
            : {}),
        },
        existing,
      );
      return {
        success: true,
        id,
        component: component.name,
        title: input.title,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Threat '${input.title}' documented on '${component.name}'`,
      };
    },
  });
}

export function documentAttackPath(ctx: ToolContext) {
  return recordTool({
    description: `Document one attack path: a route an attacker could take through the whole system, from where they start to a crown jewel. A threat tests one boundary on one component; an attack path joins several into the route that makes them matter, so it belongs to no single component.

Write it from the finished map and its threats: the entry point the actor can reach, each component and flow the route moves through, the boundary each hop crosses and the assumption or control that hop depends on, how each foothold is gained, and how the attacker moves from it to the next component. Say which hop is the weakest. Like a threat it is a hypothesis for the pentest to test, not a finding: record it when the map makes it plausible, and say where a hop is a guess.

A pentest lead reads every attack path when it plans and turns the ones it can exercise into testing objectives, so name components, flows and entry points exactly as the map does.

Document the same title again to update it.`,
    inputSchema: z.object({
      ...attackPathFields,
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const same = (r: TopologyRecord) =>
        String(r.title).toLowerCase() === input.title.toLowerCase();
      const topology = loadTopology(ctx.session.rootPath);
      if (
        topology.excluded?.some(
          (e) => e.kind === "attack-path" && same(e.record),
        )
      )
        return excludedError(`attack path "${input.title}"`);
      const existing = topology.attackPaths.find(same);
      const { toolCallDescription: _, ...record } = input;
      const id = String(existing?.id ?? newRecordId("attack-path"));
      const filepath = save(
        ctx,
        "attack-path",
        input.title,
        { ...record, ...keepAssertion(existing, input.evidence), id },
        existing,
      );
      return {
        success: true,
        id,
        title: input.title,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Attack path '${input.title}' documented`,
      };
    },
  });
}

/** Fields update_record may change, per kind; everything else carries forward verbatim. */
const UPDATABLE: Record<
  "attack-path" | "boundary" | "component" | "control" | "threat",
  readonly string[]
> = {
  "attack-path": ["actor", "crownJewel", "path"],
  boundary: ["kind", "provider", "parent", "description", "conflicts"],
  component: [
    "kind",
    "boundary",
    "tech",
    "exposure",
    "endpoints",
    "usedBy",
    "repository",
    "description",
    "atStake",
    "crownJewel",
    "trustAssumptions",
    "businessLogic",
    "members",
    "conflicts",
  ],
  control: ["kind", "appliesTo", "protects", "gaps", "conflicts"],
  threat: [
    "category",
    "entryPoint",
    "routes",
    "volumetric",
    "actor",
    "assumption",
    "scenario",
    "attackSteps",
    "preconditions",
    "impact",
    "severity",
    "likelihood",
    "likelihoodRationale",
    "controlState",
    "controls",
    "verification",
    "conflicts",
  ],
};

export function updateRecord(ctx: ToolContext) {
  return recordTool({
    description: `Change specific fields of a documented boundary, component, control, threat, or attack path, leaving every other field exactly as it is. In an update run this is how a record changes: pass only what the change affects (e.g. a component's exposure and endpoints, a control's gaps), with evidence for the change.

Do not use it to restate a record in new words, and do not touch a record whose facts did not change. Rename with document_* and renameFrom; remove with retire_record.`,
    inputSchema: z.object({
      kind: z.enum([
        "boundary",
        "component",
        "control",
        "threat",
        "attack-path",
      ]),
      id: z
        .string()
        .optional()
        .describe(
          "The record's id, as read_records and the call that documented it return it. Enough on its own.",
        ),
      name: z
        .string()
        .optional()
        .describe(
          "Without id: exact current name of the record; for a threat or attack path, its title.",
        ),
      component: z
        .string()
        .optional()
        .describe(
          "For a threat given by title: the exact name of its component, needed only when two components have a threat with that title.",
        ),
      changes: z
        .object({
          kind: z.string().optional(),
          provider: z.string().optional(),
          parent: z.string().optional(),
          boundary: z.string().optional(),
          tech: z.string().optional(),
          exposure: z.enum(["public", "private", "unknown"]).optional(),
          endpoints: z.array(z.string()).optional(),
          usedBy: z.array(z.string()).optional(),
          repository: z.string().optional(),
          description: z.string().optional(),
          atStake: z.string().optional(),
          crownJewel: z.string().optional(),
          trustAssumptions: z.array(z.string()).optional(),
          businessLogic: z.string().optional(),
          members: z.array(z.string()).optional(),
          appliesTo: z.array(z.string()).optional(),
          protects: z.string().optional(),
          gaps: z.string().optional(),
          category: z.enum(THREAT_CATEGORIES).optional(),
          entryPoint: z.string().optional(),
          routes: z.array(z.string()).optional(),
          volumetric: z.boolean().optional(),
          actor: threatActorSchema.optional(),
          assumption: z.string().optional(),
          scenario: z.string().optional(),
          attackSteps: z.array(z.string()).optional(),
          preconditions: z.array(z.string()).optional(),
          impact: z.string().optional(),
          severity: z.enum(["critical", "high", "medium", "low"]).optional(),
          likelihood: z.enum(["low", "medium", "high"]).optional(),
          likelihoodRationale: z.string().optional(),
          controls: z.array(z.string()).optional(),
          verification: z.string().optional(),
          path: z.string().optional(),
          conflicts: z
            .array(z.string())
            .optional()
            .describe(
              "Where evidence contradicts an asserted claim on this record: one line per conflict, naming the claim and what contradicts it. Added to the recorded conflicts.",
            ),
        })
        .describe("Only the fields that changed, with their new values."),
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      let record: TopologyRecord | undefined;
      const label = (t: TopologyRecord) =>
        `${t.component}: ${t.title} (${t.id})`;
      if (input.id === undefined && input.name === undefined)
        return {
          success: false,
          error: "no_record_given",
          message: "Pass the record's id, or its exact name.",
        };
      if (input.kind === "threat") {
        const threats = loadTopology(ctx.session.rootPath).threats;
        const same = (a: unknown, b: string | undefined) =>
          String(a).toLowerCase() === b?.toLowerCase();
        const matches = threats.filter((t) =>
          input.id !== undefined
            ? t.id === input.id
            : same(t.title, input.name) &&
              (input.component === undefined ||
                same(t.component, input.component)),
        );
        if (matches.length > 1)
          return {
            success: false,
            error: "ambiguous_threat",
            message: `${matches.length} threats are titled "${input.name}". Call again with the id of the one you mean: ${matches.map(label).join("; ")}.`,
          };
        record = matches[0];
        if (!record)
          return unknownReference(
            "threat",
            input.id ??
              `${input.component ? `${input.component}: ` : ""}${input.name}`,
            threats.map(label),
            "Give the threat's id, or its exact title.",
          );
      } else if (input.kind === "attack-path") {
        const paths = loadTopology(ctx.session.rootPath).attackPaths;
        record = paths.find((p) =>
          input.id !== undefined
            ? p.id === input.id
            : String(p.title).toLowerCase() === input.name?.toLowerCase(),
        );
        if (!record)
          return unknownReference(
            "attack path",
            String(input.id ?? input.name),
            paths.map((p) => `${p.title} (${p.id})`),
            "Give the attack path's id, or its exact title.",
          );
      } else {
        const known = documented(ctx, input.kind);
        record =
          input.id !== undefined
            ? [...known.values()].find((r) => r.id === input.id)
            : known.get(String(input.name).toLowerCase());
        if (!record)
          return unknownReference(
            input.kind,
            String(input.id ?? input.name),
            [...known.values()].map((r) => `${r.name} (${r.id})`),
            "Give the record's id, or its exact current name.",
          );
      }
      const recordName = String(record.name ?? record.title);
      const changes = Object.fromEntries(
        Object.entries(input.changes).filter(([, v]) => v !== undefined),
      ) as Record<string, unknown>;
      const fields = Object.keys(changes);
      if (!fields.length)
        return {
          success: false,
          error: "no_changes",
          message: "Pass at least one changed field.",
        };
      const invalid = fields.filter((f) => !UPDATABLE[input.kind].includes(f));
      if (invalid.length)
        return {
          success: false,
          error: "invalid_field",
          message: `A ${input.kind} has no updatable field ${invalid.join(", ")}. Updatable: ${UPDATABLE[input.kind].join(", ")}.`,
        };
      const kinds = {
        boundary: BOUNDARY_KINDS as readonly string[],
        component: COMPONENT_KINDS as readonly string[],
        control: CONTROL_KINDS as readonly string[],
        threat: [] as readonly string[],
        "attack-path": [] as readonly string[],
      }[input.kind];
      if (changes.kind !== undefined && !kinds.includes(String(changes.kind)))
        return {
          success: false,
          error: "invalid_kind",
          message: `kind must be one of ${kinds.join(", ")}.`,
        };

      const resolved: Record<string, unknown> = {};
      const boundaries = documented(ctx, "boundary");
      const components = documented(ctx, "component");
      const one = (
        map: Map<string, TopologyRecord>,
        name: unknown,
        what: string,
        fix: string,
      ) => {
        const found = map.get(String(name).toLowerCase());
        return found
          ? { found }
          : { error: unknownReference(what, String(name), map.keys(), fix) };
      };
      if (changes.parent !== undefined) {
        const r = one(
          boundaries,
          changes.parent,
          "boundary",
          "Document the parent boundary first.",
        );
        if ("error" in r) return r.error;
        resolved.parentId = r.found.id;
      }
      if (changes.boundary !== undefined) {
        const r = one(
          boundaries,
          changes.boundary,
          "boundary",
          "Document it with document_boundary first.",
        );
        if ("error" in r) return r.error;
        resolved.boundaryId = r.found.id;
      }
      if (changes.usedBy !== undefined) {
        const apps = new Map(
          [...components].filter(([, c]) => c.kind === "application"),
        );
        const ids: string[] = [];
        for (const n of changes.usedBy as string[]) {
          const r = one(
            apps,
            n,
            "application",
            "Use the exact name of a documented application.",
          );
          if ("error" in r) return r.error;
          ids.push(r.found.id);
        }
        resolved.usedByIds = ids;
      }
      if (changes.appliesTo !== undefined) {
        const layers = new Map([...boundaries, ...components]);
        const ids: string[] = [];
        for (const n of changes.appliesTo as string[]) {
          const r = one(
            layers,
            n,
            "layer",
            "Document it with document_boundary or document_component first.",
          );
          if ("error" in r) return r.error;
          ids.push(r.found.id);
        }
        resolved.appliesToIds = ids;
      }
      if (changes.controls !== undefined) {
        const controls = documented(ctx, "control");
        const ids: string[] = [];
        for (const n of changes.controls as string[]) {
          const r = one(
            controls,
            n,
            "control",
            "Use the exact name of a documented control.",
          );
          if ("error" in r) return r.error;
          ids.push(r.found.id);
        }
        resolved.controlIds = ids;
      }
      if (input.kind === "boundary" || input.kind === "component") {
        const refused = refuseExcludedLookalike(
          ctx,
          input.kind,
          recordName,
          { ...record, ...changes, ...resolved },
          record,
        );
        if (refused) return refused;
      }
      const unchanged = fields.every(
        (f) => JSON.stringify(record[f]) === JSON.stringify(changes[f]),
      );
      if (unchanged)
        return {
          success: true,
          kind: input.kind,
          id: record.id,
          name: recordName,
          changed: [],
          message: `Already applied: ${input.kind} '${recordName}' has these values for ${fields.join(", ")}. Nothing was written.`,
        };
      const prior = Array.isArray(record.evidence) ? record.evidence : [];
      const key =
        input.kind === "threat"
          ? `${record.component}__${record.title}`
          : String(record.name ?? record.title);
      const displayName = record.name ?? record.title;
      const filepath = save(
        ctx,
        input.kind,
        key,
        {
          ...record,
          ...changes,
          ...resolved,
          evidence: [...prior, ...input.evidence],
        },
        record,
      );
      return {
        success: true,
        kind: input.kind,
        id: record.id,
        name: displayName,
        changed: fields,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Updated ${input.kind} '${displayName}': ${fields.join(", ")}`,
      };
    },
  });
}

export function retireRecord(ctx: ToolContext) {
  return recordTool({
    description: `Retire a boundary, component, flow, control, threat, or attack path that no longer exists or no longer applies — the only way to remove something from the map. Use it in an update run when evidence shows the thing is gone: a host that no longer resolves or answers, a resource removed from IaC or absent from the cloud inventory, a route deleted from code.

Never retire something only because you did not look at it again, or to replace it with a renamed record (rename with renameFrom instead). Retiring a component does not retire its flows or controls; review_topology lists the ones left pointing at it.`,
    inputSchema: z.object({
      kind: z.enum([
        "boundary",
        "component",
        "flow",
        "control",
        "threat",
        "attack-path",
      ]),
      name: z
        .string()
        .optional()
        .describe(
          "Exact current name, for a boundary, component, or control; for a threat or an attack path, its title.",
        ),
      component: z.string().optional().describe("For a threat: its component."),
      from: z.string().optional().describe("For a flow: its source component."),
      to: z.string().optional().describe("For a flow: its target component."),
      label: z.string().optional().describe("For a flow: its label."),
      reason: z
        .string()
        .describe(
          "What shows it is gone, e.g. 'api-old.example.com no longer resolves', 'queue removed from infra/queues.ts in abc123'.",
        ),
      evidence: evidenceSchema,
      toolCallDescription,
    }),
    execute: async (input) => {
      const topology = loadTopology(ctx.session.rootPath);
      let record: TopologyRecord | undefined;
      if (input.kind === "flow") {
        record = topology.flows.find(
          (f) =>
            String(f.from).toLowerCase() === input.from?.toLowerCase() &&
            String(f.to).toLowerCase() === input.to?.toLowerCase() &&
            String(f.label ?? "").toLowerCase() ===
              (input.label ?? "").toLowerCase(),
        );
        if (!record)
          return unknownReference(
            "flow",
            `${input.from} → ${input.to} (${input.label})`,
            topology.flows.map((f) => `${f.from} → ${f.to} (${f.label})`),
            "Give the flow's exact from, to, and label.",
          );
      } else if (input.kind === "threat") {
        record = topology.threats.find(
          (t) =>
            String(t.component).toLowerCase() ===
              input.component?.toLowerCase() &&
            String(t.title).toLowerCase() === input.name?.toLowerCase(),
        );
        if (!record)
          return unknownReference(
            "threat",
            `${input.component}: ${input.name}`,
            topology.threats.map((t) => `${t.component}: ${t.title}`),
            "Give the threat's exact component and title.",
          );
      } else if (input.kind === "attack-path") {
        record = topology.attackPaths.find(
          (p) => String(p.title).toLowerCase() === input.name?.toLowerCase(),
        );
        if (!record)
          return unknownReference(
            "attack path",
            input.name ?? "",
            topology.attackPaths.map((p) => String(p.title)),
            "Give the attack path's exact title.",
          );
      } else {
        const known = documented(ctx, input.kind);
        record = input.name ? known.get(input.name.toLowerCase()) : undefined;
        if (!record)
          return unknownReference(
            input.kind,
            input.name ?? "",
            known.keys(),
            "Give the exact current name.",
          );
      }
      const name =
        input.kind === "flow"
          ? `${record.from}__${record.to}__${record.label}`
          : input.kind === "threat"
            ? `${record.component}__${record.title}`
            : String(record.name ?? record.title);
      if (record.assertedBy)
        return refuseAsserted(
          ctx,
          input.kind,
          name,
          record,
          `recon would retire: ${input.reason}`,
          input.evidence,
        );
      const filepath = save(ctx, input.kind, name, {
        ...record,
        status: "retired",
        retiredReason: input.reason,
        evidence: input.evidence,
      });
      return {
        success: true,
        kind: input.kind,
        id: record.id,
        ...(isSandboxed(ctx) ? {} : { filepath }),
        message: `Retired ${input.kind} '${name.replace(/__/g, " → ")}'`,
      };
    },
  });
}

export function mergeRecords(ctx: ToolContext) {
  return recordTool({
    description: `Fold a duplicate boundary, component or control into the record that should remain — for two records documented under different names for one thing (review_topology reports likely pairs as possible-duplicate or duplicate-control).

Everything that pointed at the duplicate moves to the kept record: flows (a flow that becomes a copy of one the kept record already has is retired), controls, the applications that use it, and — for a boundary — the components and boundaries inside it. For a control, the threats that named the duplicate name the kept control, which also takes on what the duplicate applied to. The duplicate is then retired. Document the kept record again afterwards if the duplicate held details it lacks.`,
    inputSchema: z.object({
      kind: z.enum(["boundary", "component", "control"]),
      keep: z.string().describe("Exact name of the record to keep."),
      duplicate: z
        .string()
        .describe("Exact name of the record to fold into it and retire."),
      toolCallDescription,
    }),
    execute: async (input) => {
      const known = documented(ctx, input.kind);
      const keep = known.get(input.keep.toLowerCase());
      const dup = known.get(input.duplicate.toLowerCase());
      if (!keep || !dup)
        return unknownReference(
          input.kind,
          keep ? input.duplicate : input.keep,
          known.keys(),
          "Give the exact current names of both records.",
        );
      if (keep.id === dup.id)
        return {
          success: false,
          error: "same_record",
          message: "keep and duplicate are the same record.",
        };
      if (dup.assertedBy)
        return refuseAsserted(
          ctx,
          input.kind,
          String(dup.name),
          dup,
          `recon would merge into "${keep.name}"`,
        );
      const topology = loadTopology(ctx.session.rootPath);
      const isDup = (id: unknown, name: unknown) =>
        id === dup.id ||
        (id === undefined &&
          String(name).toLowerCase() === String(dup.name).toLowerCase());
      const swap = (ids: unknown, names: unknown) => {
        const nameList = Array.isArray(names) ? names.map(String) : [];
        const idList = Array.isArray(ids)
          ? ids.map(String)
          : nameList.map(() => undefined);
        const pairs = nameList.map((n, i) =>
          isDup(idList[i], n) ? [keep.id, String(keep.name)] : [idList[i], n],
        );
        const seen = new Set<string>();
        const kept = pairs.filter(([id, n]) => {
          const k = String(id ?? n).toLowerCase();
          if (seen.has(k)) return false;
          seen.add(k);
          return true;
        });
        return { ids: kept.map(([id]) => id), names: kept.map(([, n]) => n) };
      };
      let moved = 0;
      let retiredFlows = 0;

      if (input.kind === "component") {
        const keys = new Set(
          topology.flows
            .filter((f) => !isDup(f.fromId, f.from) && !isDup(f.toId, f.to))
            .map((f) =>
              flowKey(
                String(f.fromId ?? f.from),
                String(f.toId ?? f.to),
                f.label,
              ),
            ),
        );
        for (const f of topology.flows) {
          const fromDup = isDup(f.fromId, f.from);
          const toDup = isDup(f.toId, f.to);
          if (!fromDup && !toDup) continue;
          const fromId = fromDup ? keep.id : f.fromId;
          const toId = toDup ? keep.id : f.toId;
          const key = flowKey(
            String(fromId ?? f.from),
            String(toId ?? f.to),
            f.label,
          );
          const name = `${f.from}__${f.to}__${f.label}`;
          if (fromId === toId || keys.has(key)) {
            save(ctx, "flow", name, {
              ...f,
              status: "retired",
              retiredReason: `Merged into "${keep.name}"`,
            });
            retiredFlows++;
            continue;
          }
          keys.add(key);
          save(ctx, "flow", name, {
            ...f,
            ...(fromDup ? { from: keep.name, fromId: keep.id } : {}),
            ...(toDup ? { to: keep.name, toId: keep.id } : {}),
          });
          moved++;
        }
        for (const c of topology.components) {
          if (
            c.id === dup.id ||
            !(
              Array.isArray(c.usedBy) &&
              c.usedBy.some((n, i) =>
                isDup((c.usedByIds as unknown[] | undefined)?.[i], n),
              )
            )
          )
            continue;
          const { ids, names } = swap(c.usedByIds, c.usedBy);
          save(ctx, "component", String(c.name), {
            ...c,
            usedBy: names,
            usedByIds: ids,
          });
          moved++;
        }
      } else if (input.kind === "boundary") {
        for (const c of topology.components)
          if (isDup(c.boundaryId, c.boundary)) {
            save(ctx, "component", String(c.name), {
              ...c,
              boundary: keep.name,
              boundaryId: keep.id,
            });
            moved++;
          }
        for (const b of topology.boundaries)
          if (
            b.id !== dup.id &&
            b.parent !== undefined &&
            isDup(b.parentId, b.parent)
          ) {
            save(ctx, "boundary", String(b.name), {
              ...b,
              parent: keep.name,
              parentId: keep.id,
            });
            moved++;
          }
      }
      if (input.kind === "control") {
        for (const t of topology.threats) {
          const ids = t.controlIds as unknown[] | undefined;
          if (
            !(
              Array.isArray(t.controls) &&
              t.controls.some((n, i) => isDup(ids?.[i], n))
            )
          )
            continue;
          const swapped = swap(t.controlIds, t.controls);
          save(ctx, "threat", `${t.component}__${t.title}`, {
            ...t,
            controls: swapped.names,
            controlIds: swapped.ids,
          });
          moved++;
        }
        const applies = swap(
          [
            ...((keep.appliesToIds as unknown[] | undefined) ?? []),
            ...((dup.appliesToIds as unknown[] | undefined) ?? []),
          ],
          [
            ...((keep.appliesTo as unknown[] | undefined) ?? []),
            ...((dup.appliesTo as unknown[] | undefined) ?? []),
          ],
        );
        save(ctx, "control", String(keep.name), {
          ...keep,
          appliesTo: applies.names,
          appliesToIds: applies.ids,
        });
      }
      for (const c of input.kind === "control" ? [] : topology.controls) {
        const ids = c.appliesToIds as unknown[] | undefined;
        if (
          !(
            Array.isArray(c.appliesTo) &&
            c.appliesTo.some((n, i) => isDup(ids?.[i], n))
          )
        )
          continue;
        const swapped = swap(c.appliesToIds, c.appliesTo);
        save(ctx, "control", String(c.name), {
          ...c,
          appliesTo: swapped.names,
          appliesToIds: swapped.ids,
        });
        moved++;
      }
      if (input.kind === "component") {
        const keptTitles = new Set(
          topology.threats
            .filter((t) => t.componentId === keep.id)
            .map((t) => String(t.title).toLowerCase()),
        );
        for (const t of topology.threats) {
          if (!isDup(t.componentId, t.component)) continue;
          const key = `${t.component}__${t.title}`;
          if (keptTitles.has(String(t.title).toLowerCase())) {
            save(ctx, "threat", key, {
              ...t,
              status: "retired",
              retiredReason: `Merged into "${keep.name}"`,
            });
            continue;
          }
          keptTitles.add(String(t.title).toLowerCase());
          save(ctx, "threat", key, {
            ...t,
            component: keep.name,
            componentId: keep.id,
          });
          moved++;
        }
      }
      save(ctx, input.kind, String(dup.name), {
        ...dup,
        status: "retired",
        retiredReason: `Merged into "${keep.name}"`,
      });
      return {
        success: true,
        kept: keep.name,
        retired: dup.name,
        referencesMoved: moved,
        flowsRetired: retiredFlows,
        message: `Merged '${dup.name}' into '${keep.name}': ${moved} reference(s) moved, ${retiredFlows} duplicate flow(s) retired.`,
      };
    },
  });
}

/** One problem `review_topology` found, with the fix it expects. */
export interface TopologyIssue {
  check:
    | "placed-at-vpc-level"
    | "vpc-without-subnets"
    | "names-two-parts"
    | "public-without-host"
    | "client-off-device"
    | "references-retired"
    | "possible-duplicate"
    | "no-threats"
    | "no-crown-jewels"
    | "crown-jewel-uncovered"
    | "crown-jewel-no-path"
    | "boundary-untested"
    | "threat-untestable"
    | "routes-left-off"
    | "routes-unlisted"
    | "threat-without-controls"
    | "duplicate-control"
    | "component-undescribed"
    | "unconnected";
  subject: string;
  fix: string;
  /** False for a note the agent weighs but need not act on. */
  blocking: boolean;
}

/** Checks whose match is a hint, because acting on every one rewards padding the record. */
const NOTES: ReadonlySet<TopologyIssue["check"]> = new Set([
  "routes-left-off",
  "no-threats",
  "crown-jewel-no-path",
]);

/** Deterministic checks over the documented topology. */
export function reviewTopologyRecords(ctx: ToolContext): TopologyIssue[] {
  const topology = loadTopology(ctx.session.rootPath);
  const boundaries = topology.boundaries;
  const components = topology.components;
  const flows = topology.flows;
  const lower = (v: unknown) => String(v ?? "").toLowerCase();
  const retired = new Set(
    topology.retired
      .filter((r) => r.kind === "component" || r.kind === "boundary")
      .map((r) => lower(r.record.name)),
  );
  const pointsAtRetired = (names: unknown[]) =>
    names.find((n) => retired.has(lower(n)));
  const subnetParents = new Set(
    boundaries.filter((b) => b.kind === "subnet").map((b) => lower(b.parent)),
  );
  const vpcs = new Set(
    boundaries.filter((b) => b.kind === "vpc").map((b) => lower(b.name)),
  );
  const devices = new Set(
    boundaries
      .filter((b) => b.kind === "user-device")
      .map((b) => lower(b.name)),
  );
  const flowEnds = new Set(flows.flatMap((f) => [lower(f.from), lower(f.to)]));
  const issues: Omit<TopologyIssue, "blocking">[] = [];

  for (const vpc of vpcs)
    if (!subnetParents.has(vpc))
      issues.push({
        check: "vpc-without-subnets",
        subject: vpc,
        fix: "Document its subnet tiers (at least public and private) and move its components into them.",
      });
  for (const c of components) {
    const name = String(c.name);
    if (vpcs.has(lower(c.boundary)) && subnetParents.has(lower(c.boundary)))
      issues.push({
        check: "placed-at-vpc-level",
        subject: name,
        fix: "Place it in the subnet tier where it runs (public for internet-facing load balancers, NAT, elastic IPs; private for functions, containers, datastores).",
      });
    if (/\s\+\s/.test(name))
      issues.push({
        check: "names-two-parts",
        subject: name,
        fix: "If the parts run in different boundaries (e.g. a Worker and the Lambda behind it), document each as its own component and connect them with a flow.",
      });
    if (
      c.exposure === "public" &&
      (c.kind === "entrypoint" || c.kind === "application") &&
      !(Array.isArray(c.endpoints) && c.endpoints.length)
    )
      issues.push({
        check: "public-without-host",
        subject: name,
        fix: "Record its concrete host — a pentest cannot be scoped to it otherwise.",
      });
    if ((c.kind === "client") !== devices.has(lower(c.boundary)))
      issues.push({
        check: "client-off-device",
        subject: name,
        fix:
          c.kind === "client"
            ? "Place the client in a user-device boundary — it runs on users' devices, not in the organization's infrastructure."
            : "Only clients live in a user-device boundary; place it where it runs, or document it as a client.",
      });
    if (!String(c.description ?? "").trim())
      issues.push({
        check: "component-undescribed",
        subject: name,
        fix: "update_record it with a description: what it is responsible for, who operates it, and the security decisions it makes.",
      });
    if (!flowEnds.has(lower(name)))
      issues.push({
        check: "unconnected",
        subject: name,
        fix: "Document the flows that reach it and that it makes, or remove it if it is not on an attack path.",
      });
  }
  for (const f of flows) {
    const gone = pointsAtRetired([f.from, f.to]);
    if (gone)
      issues.push({
        check: "references-retired",
        subject: `${f.from} → ${f.to} (${f.label})`,
        fix: `It reaches the retired '${gone}': retire the flow too, or document the component again if it still exists.`,
      });
  }
  for (const c of topology.controls) {
    const gone = pointsAtRetired(Array.isArray(c.appliesTo) ? c.appliesTo : []);
    if (gone)
      issues.push({
        check: "references-retired",
        subject: String(c.name),
        fix: `It applies to the retired '${gone}': update appliesTo, or retire the control if nothing it protects remains.`,
      });
  }
  const retiredControls = new Map(
    topology.retired
      .filter((r) => r.kind === "control")
      .map((r) => [r.record.id, String(r.record.name)]),
  );
  for (const t of topology.threats) {
    const goneControl = (Array.isArray(t.controlIds) ? t.controlIds : [])
      .map((id) => retiredControls.get(String(id)))
      .find(Boolean);
    if (goneControl)
      issues.push({
        check: "references-retired",
        subject: `${t.component}: ${t.title}`,
        fix: `It names the retired control '${goneControl}': update_record its controls to the ones that still stand in its way.`,
      });
  }
  for (const t of topology.threats) {
    const gone = pointsAtRetired([t.component]);
    if (gone)
      issues.push({
        check: "references-retired",
        subject: `${t.component}: ${t.title}`,
        fix: `It targets the retired '${gone}': retire the threat. If the scenario applies elsewhere, document it on the surviving component.`,
      });
  }
  const threatened = new Set(topology.threats.map((t) => lower(t.component)));
  for (const c of components)
    if (
      !UNTHREATENED_KINDS.has(String(c.kind)) &&
      !threatened.has(lower(c.name))
    )
      issues.push({
        check: "no-threats",
        subject: String(c.name),
        fix: "No threat ends on it. That is fine when the paths to the crown jewels pass through it and are recorded where they end; give it its own threats when it is a foothold or an entry point nothing else covers.",
      });
  // Coverage is counted where the threat model is planned from: each crown jewel against each attacker profile, and each control assumed to hold.
  const jewels = new Map<string, { name: string; holders: Set<string> }>();
  for (const c of components) {
    const name = String(c.crownJewel ?? "").trim();
    if (!name) continue;
    const jewel = jewels.get(lower(name)) ?? { name, holders: new Set() };
    jewel.holders.add(lower(c.name));
    jewels.set(lower(name), jewel);
  }
  if (components.length && !jewels.size)
    issues.push({
      check: "no-crown-jewels",
      subject: "the map",
      fix: "No component names a crown jewel. Decide what an attacker wants from this system, and update_record each component that holds or guards one with crownJewel, the same name on each.",
    });
  for (const { name, holders } of jewels.values()) {
    const seen = new Set(
      topology.threats
        .filter((t) => holders.has(lower(t.component)))
        .map((t) => String(t.actor)),
    );
    const missing = THREAT_ACTORS.filter((a) => !seen.has(a));
    if (missing.length)
      issues.push({
        check: "crown-jewel-uncovered",
        subject: `${name}: ${missing.join(", ")}`,
        fix: `No threat with ${missing.length > 1 ? "these actors" : "this actor"} ends on a component holding ${name}. For each, document the path that actor would try, as a hypothesis; where a boundary should stop them, document that as the threat with controlState holds, so the pentest tests the boundary. A profile that does not exist for this system goes in the report's limitations with the reason.`,
      });
    if (!topology.attackPaths.some((p) => lower(p.crownJewel) === lower(name)))
      issues.push({
        check: "crown-jewel-no-path",
        subject: name,
        fix: `No attack path ends at ${name}. Have a worker follow the routes to it from outside, hop by hop, and record each with document_attack_path, naming the crown jewel exactly as here. When none exists, say so in the report's limitations.`,
      });
  }
  if (topology.threats.length) {
    const tested = new Set(
      topology.threats.flatMap((t) =>
        Array.isArray(t.controls) ? t.controls.map(lower) : [],
      ),
    );
    for (const c of topology.controls)
      if (!tested.has(lower(c.name)))
        issues.push({
          check: "boundary-untested",
          subject: String(c.name),
          fix: "The system assumes this control holds and no threat names it. Document what an attacker would try in order to get past it, from the actor it is meant to stop, or add it to the controls of a threat that already does.",
        });
  }
  const has = (v: unknown) => typeof v === "string" && v.trim().length > 0;
  for (const t of topology.threats) {
    const missing = [
      !has(t.entryPoint) && "entry point",
      !(Array.isArray(t.attackSteps) && t.attackSteps.length) && "attack steps",
      !has(t.severity) && "severity",
      !has(t.verification) && "verification",
    ].filter(Boolean);
    if (missing.length)
      issues.push({
        check: "threat-untestable",
        subject: `${t.component}: ${t.title}`,
        fix: `A pentest cannot act on it yet. update_record it with its ${missing.join(", ")}.`,
      });
  }
  for (const c of components) {
    const own = topology.threats.filter(
      (t) => lower(t.component) === lower(c.name),
    );
    const mentioned = resourcesIn(JSON.stringify([c, ...own]));
    for (const t of own) {
      const unlisted = routesUnlisted(t);
      if (unlisted.length)
        issues.push({
          check: "routes-unlisted",
          subject: `${t.component}: ${t.title}`,
          fix: `It names ${unlisted.join(", ")} but lists no routes, so the pentest plans one objective for all of them. update_record it with routes: each route of every resource the weakness applies to.`,
        });
      const missing = routesLeftOff(t, mentioned);
      if (missing.length)
        issues.push({
          check: "routes-left-off",
          subject: `${t.component}: ${t.title}`,
          fix: `Other records on ${c.name} name ${missing.join(", ")}, which this threat's routes leave out. If the weakness applies there, update_record it to add those routes; if it does not, leave it.`,
        });
    }
  }
  for (const t of topology.threats) {
    if (Array.isArray(t.controls) && t.controls.length) continue;
    const onComponent = topology.controls
      .filter(
        (c) =>
          Array.isArray(c.appliesTo) &&
          c.appliesTo.some((n) => lower(n) === lower(t.component)),
      )
      .map((c) => String(c.name));
    if (onComponent.length)
      issues.push({
        check: "threat-without-controls",
        subject: `${t.component}: ${t.title}`,
        fix: `It names no controls, but ${t.component} has ${onComponent.join(", ")}. update_record it with the controls that should stop it and whose gap it gets through. Leave it empty only when none of them stands in its way, and say why in likelihoodRationale.`,
      });
  }
  for (const p of duplicateControls(topology.controls))
    issues.push({
      check: "duplicate-control",
      subject: `${p.a.name} / ${p.b.name}`,
      fix: `They look like one control on ${p.shared.join(", ")}. If they are, update_record one with what the other adds to protects and gaps, then merge_records with kind control to fold the other into it, which moves the threats that name it; if not, rename one with document_control renameFrom so the names say what differs.`,
    });
  for (const kind of ["boundary", "component"] as const)
    for (const p of duplicatePairs(
      kind,
      kind === "boundary" ? boundaries : components,
    ))
      issues.push({
        check: "possible-duplicate",
        subject: `${p.a.name} / ${p.b.name}`,
        fix: `They look like one ${kind} (${p.reason}). If they are, merge_records keeps one and folds the other into it; if not, document one again with distinctFrom naming the other.`,
      });
  return issues.map((issue) => ({
    ...issue,
    blocking: !NOTES.has(issue.check),
  }));
}

export function reviewTopology(ctx: ToolContext) {
  return tool({
    description: `Check the documented topology for structural problems before finalizing: VPCs without subnet tiers, components placed at the VPC level instead of a subnet, components whose name joins two parts, public entry points and applications without a concrete host, clients outside a user-device boundary (or other components inside one), components with no flows, threats whose entry point names several resources without listing their routes, threats that name no controls on a component that has them, and controls documented twice.

Resolve every issue by documenting again with the same name (or splitting a component in two), then call review_topology again until it reports none or the remaining ones are explained in the component's description. Notes are hints, not work: a route-listing threat that leaves out resources other records on the component name is one. Act on a note only where the weakness really applies.`,
    inputSchema: z.object({ toolCallDescription }),
    execute: async () => {
      const all = reviewTopologyRecords(ctx);
      const issues = all.filter((i) => i.blocking);
      const notes = all.filter((i) => !i.blocking);
      return {
        success: true,
        issueCount: issues.length,
        issues,
        ...(notes.length ? { notes } : {}),
        message: issues.length
          ? `${issues.length} topology issue(s) to resolve`
          : "No topology issues found",
      };
    },
  });
}

/** The active documented topology in a session, references resolved to current names. */
export function readDocumentedTopology(sessionRoot: string): MermaidTopology {
  const topology = loadTopology(sessionRoot);
  const latest = (kind: "boundary" | "component" | "control") =>
    topology[COLLECTION[kind]];
  const optional = (v: unknown) => (v == null ? undefined : String(v));
  // A control keeps its excluded targets in the record; the diagram leaves them out.
  const out = new Set((topology.excluded ?? []).map((e) => e.record.id));
  return {
    boundaries: latest("boundary").map((r) => ({
      name: String(r.name),
      kind: String(r.kind),
      parent: optional(r.parent),
    })),
    components: latest("component").map((r) => ({
      name: String(r.name),
      kind: String(r.kind),
      boundary: String(r.boundary),
      exposure: optional(r.exposure),
    })),
    flows: topology.flows.map((r) => ({
      from: String(r.from),
      to: String(r.to),
      label: optional(r.label),
    })),
    controls: latest("control").map((r) => ({
      name: String(r.name),
      appliesTo: Array.isArray(r.appliesTo)
        ? r.appliesTo
            .map(String)
            .filter(
              (_, i) =>
                !out.has(
                  String((r.appliesToIds as unknown[] | undefined)?.[i]),
                ),
            )
        : [],
      gaps: optional(r.gaps),
    })),
  };
}

/**
 * What a recon worker is told about the map when it is spawned, so it adds
 * to the records the orchestrator and other workers made instead of
 * documenting the same things under its own names.
 */
export function describeMapForWorker(sessionRoot: string): string {
  const topology = loadTopology(sessionRoot);
  const excluded = topology.excluded ?? [];
  if (
    !topology.boundaries.length &&
    !topology.components.length &&
    !excluded.length
  )
    return "";
  const line = (r: TopologyRecord, where: unknown) =>
    `- ${r.name} (${r.kind}${where ? `, in ${where}` : ""})`;
  const skip = excluded.filter(
    (e) => e.kind === "boundary" || e.kind === "component",
  );
  return `## Already documented
These records exist; read_records returns any of them in full, with the flows, controls and threats around it. Reuse their exact names: document one again under the same name to add to it, and attach flows and controls to these names. Create a record only for something not listed — never a second record for one of these under another name.
Boundaries:
${topology.boundaries.map((b) => line(b, b.parent)).join("\n") || "- none"}
Components:
${topology.components.map((c) => line(c, c.boundary)).join("\n") || "- none"}${
  skip.length
    ? `
Excluded (out of the map and out of testing; never document these, or anything that looks like them):
${skip.map((e) => `- ${e.record.name} (${e.record.kind}, excluded)`).join("\n")}`
    : ""
}`;
}

/**
 * What a session has documented so far, for a continuation pass that picks up
 * where an earlier pass stopped.
 */
export function describeDocumentedTopology(
  sessionRoot: string,
  pass: number,
): string {
  const ctx = { session: { rootPath: sessionRoot } } as ToolContext;
  const names = (kind: "boundary" | "component" | "control") =>
    [...documented(ctx, kind).values()].map((r) => String(r.name));
  const flows = loadTopology(sessionRoot).flows.length;
  const issues = reviewTopologyRecords(ctx).filter((i) => i.blocking);
  const list = (items: string[]) => (items.length ? items.join("; ") : "none");
  return `## Continue (pass ${pass + 1})
An earlier pass stopped before calling create_attack_surface_report. Everything it documented is kept; do not re-document it unless you are correcting it, and do not start over.
- Boundaries: ${list(names("boundary"))}
- Components: ${list(names("component"))}
- Controls: ${list(names("control"))}
- Flows: ${flows}
- review_topology issues: ${issues.length ? issues.map((i) => `${i.check}: ${i.subject}`).join("; ") : "none"}
Pick up from here: finish mapping the components, flows, and controls that are still missing, resolve the review_topology issues, then call create_attack_surface_report. Keep calling tools until the report is written.`;
}
