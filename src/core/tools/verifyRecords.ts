import { tool } from "ai";
import { z } from "zod";
import { getModelSettings } from "../ai";
import { inheritRuntime } from "../harness/inheritRuntime";
import { childDepth } from "../harness/subagentDepth";
import {
  DEFAULT_SUBAGENT_CONCURRENCY,
  type SpawnOptions,
  spawnBatch,
} from "../harness/subagentSpawner";
import {
  loadTopology,
  type RecordKind,
  type TopologyRecord,
  writeRecord,
} from "./topologyRecords";
import type { ToolContext } from "./types";

const MAX_RECORDS = 40;
const CLAIMS_PER_VERIFIER = 8;

/** The fields of a record that state something about the system, as opposed to its bookkeeping or its author's argument. */
const CLAIM_FIELDS = [
  "kind",
  "provider",
  "parent",
  "boundary",
  "exposure",
  "endpoints",
  "members",
  "description",
  "trustAssumptions",
  "from",
  "to",
  "label",
  "carries",
  "appliesTo",
  "protects",
  "gaps",
];

type Entry = { kind: RecordKind; record: TopologyRecord };

const refs = (r: TopologyRecord): string[] => [
  ...new Set(
    (Array.isArray(r.evidence) ? r.evidence : [])
      .map((e) => (e as { ref?: unknown }).ref)
      .filter((ref): ref is string => typeof ref === "string" && ref !== ""),
  ),
];

function claim({ kind, record }: Entry): string {
  const stated = CLAIM_FIELDS.filter(
    (f) => record[f] !== undefined && record[f] !== "",
  ).map((f) => `  ${f}: ${JSON.stringify(record[f])}`);
  return [
    `Claim ${record.id}: the ${kind} "${record.name ?? `${record.from} → ${record.to}`}"`,
    ...stated,
    `  cited: ${refs(record).join(", ") || "nothing"}`,
  ].join("\n");
}

type Topology = ReturnType<typeof loadTopology>;

/**
 * The records every threat rests on: each boundary, each control, and each flow whose two ends
 * sit in different boundaries (an end that is not a documented component counts as outside).
 */
export function foundationRecords(topology: Topology): Entry[] {
  const boundaryOf = new Map(
    topology.components.map((c) => [String(c.name), c.boundary]),
  );
  return [
    ...topology.boundaries.map((record) => ({
      kind: "boundary" as const,
      record,
    })),
    ...topology.controls.map((record) => ({
      kind: "control" as const,
      record,
    })),
    ...topology.flows
      .filter(
        (f) => boundaryOf.get(String(f.from)) !== boundaryOf.get(String(f.to)),
      )
      .map((record) => ({ kind: "flow" as const, record })),
  ];
}

/**
 * Factory for the `verify_records` tool: has agents that never saw how a record was reached
 * check it against the sources it cites, and writes each verdict onto the record.
 */
export function verifyRecords(ctx: ToolContext) {
  return tool({
    description: `Have independent verifiers check documented records against the sources they cite, and save each verdict on its record.

Each verifier starts fresh: it gets what a record states and the sources it cites, not how it was reached. It checks structure, not wording: that the thing exists, sits where the record puts it, connects the components it names, and that a control runs where it is said to apply. Verdicts are confirmed, contradicted or inconclusive; a record no verifier answered for stays not checked. A confirmed record may carry a note on a detail of its wording; a note is a hint, not a verdict.

Called with no ids (omitted or an empty list) it checks every boundary, every control and every flow that crosses a boundary that has no verdict yet. Call it that way once, when the map is documented and no worker is still running, before threat modeling builds on it. Pass ids to add other records the model depends on, such as a component holding a crown jewel, up to ${MAX_RECORDS} a call.

A contradicted record must be corrected or retired; the report is refused while one stands. An inconclusive one stays, and the report lists it. Changing a record clears its verdict, and the report says how many were not checked; a corrected record does not need checking again.`,
    inputSchema: z.object({
      ids: z
        .array(z.string())
        .max(MAX_RECORDS)
        .optional()
        .describe(
          "Ids of boundaries, components, flows and controls to check, as read_records gives them. Omit, or pass an empty list, to check every boundary, control and boundary-crossing flow not yet checked.",
        ),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async ({ ids: given }, { toolCallId }) => {
      // Some providers require every parameter, so "no ids" can arrive as [] or [""].
      const named = given?.filter((id) => id.trim());
      const ids = named?.length ? named : undefined;
      const running =
        ctx.subagentSpawner?.liveChildren?.(ctx.subagentId ?? ctx.session.id) ??
        [];
      if (running.length)
        throw new Error(
          `${running.length} worker(s) are still running and may change these records: ${running.map((c) => c.name ?? c.childId).join(", ")}. Wait for them to finish, then verify.`,
        );
      const topology = loadTopology(ctx.session.rootPath);
      const all: Entry[] = (
        [
          ["boundary", topology.boundaries],
          ["component", topology.components],
          ["flow", topology.flows],
          ["control", topology.controls],
        ] as const
      ).flatMap(([kind, records]) =>
        records.map((record) => ({ kind, record })),
      );
      const wanted = new Set(ids);
      const entries = ids
        ? all.filter((e) => wanted.has(String(e.record.id)))
        : foundationRecords(topology).filter((e) => !e.record.check);
      const unknown = (ids ?? []).filter(
        (id) => !entries.some((e) => e.record.id === id),
      );
      if (unknown.length)
        throw new Error(
          `No boundary, component, flow or control has id ${unknown.join(", ")}. Take ids from read_records.`,
        );

      // Records citing the same source go to the same verifier, so it is read once.
      entries.sort((a, b) =>
        (refs(a.record)[0] ?? "").localeCompare(refs(b.record)[0] ?? ""),
      );
      const batches: Entry[][] = [];
      for (let i = 0; i < entries.length; i += CLAIMS_PER_VERIFIER)
        batches.push(entries.slice(i, i + CLAIMS_PER_VERIFIER));

      const subagentDepth =
        ctx.subagentDepth && childDepth(ctx.subagentDepth, "recon-verifier");
      const settled = await spawnBatch(
        ctx.subagentSpawner,
        batches.map(
          (batch, index): SpawnOptions<unknown> => ({
            spec: {
              type: "agent",
              agent: "recon-verifier",
              task: `Check each of these ${batch.length} claims and return a verdict for every id.\n\n${batch.map(claim).join("\n\n")}`,
              input: {},
            },
            runtime: {
              session: ctx.session,
              ...getModelSettings(ctx),
              ...inheritRuntime(ctx),
              abortSignal: ctx.abortSignal,
              sandbox: ctx.sandbox,
              subagentDepth,
            },
            parentBus: ctx.eventBus,
            subagentName: `Verify records ${index + 1}/${batches.length}`,
            lifecycleInput: { records: batch.map((e) => e.record.id) },
            parentSubagentId: ctx.subagentId,
            parentSessionId: ctx.subagentId ?? ctx.session.id,
            parentToolCallId: toolCallId,
            stampChildSessionId: true,
          }),
        ),
        {
          concurrency: ctx.subagentConcurrency ?? DEFAULT_SUBAGENT_CONCURRENCY,
          abortSignal: ctx.abortSignal,
        },
      );

      const checkedAt = new Date().toISOString();
      const results: Record<string, unknown>[] = [];
      const answered = new Set<string>();
      for (const [index, outcome] of settled.entries()) {
        const verdicts =
          outcome.status === "fulfilled"
            ? ((outcome.value as { verdicts?: unknown } | null)?.verdicts ?? [])
            : [];
        for (const v of Array.isArray(verdicts) ? verdicts : []) {
          const entry = batches[index]?.find((e) => e.record.id === v?.id);
          if (!entry || answered.has(v.id)) continue;
          answered.add(v.id);
          const name = String(
            entry.record.name ?? `${entry.record.from} → ${entry.record.to}`,
          );
          writeRecord(
            ctx.session.rootPath,
            ctx.session.id,
            entry.kind,
            entry.kind === "flow"
              ? `${entry.record.from}__${entry.record.to}__${entry.record.label}`
              : name,
            {
              ...entry.record,
              check: {
                verdict: v.verdict,
                reason: v.reason,
                ...(v.verdict === "confirmed" && v.note
                  ? { note: v.note }
                  : {}),
                checkedAt,
              },
            },
          );
          results.push({
            id: v.id,
            kind: entry.kind,
            name,
            verdict: v.verdict,
            reason: v.reason,
            ...(v.verdict === "confirmed" && v.note ? { note: v.note } : {}),
          });
        }
      }
      const notChecked = entries
        .filter((e) => !answered.has(String(e.record.id)))
        .map((e) => String(e.record.id));
      const count = (verdict: string) =>
        results.filter((r) => r.verdict === verdict).length;
      return {
        success: true,
        confirmed: count("confirmed"),
        contradicted: count("contradicted"),
        inconclusive: count("inconclusive"),
        notChecked,
        verdicts: results.filter((r) => r.verdict !== "confirmed"),
        notes: results
          .filter((r) => r.note)
          .map(({ id, name, note }) => ({ id, name, note })),
        message: `${count("confirmed")} confirmed, ${count("contradicted")} contradicted, ${count("inconclusive")} inconclusive, ${notChecked.length} not checked. Correct or retire each contradicted record from what its reason says is true, once, and do not check the corrections again. Notes are wording: apply one where it would change a threat, and leave the rest.`,
      };
    },
  });
}
