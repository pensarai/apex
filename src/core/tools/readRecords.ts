import { tool } from "ai";
import { z } from "zod";
import {
  loadTopology,
  type RecordKind,
  type TopologyRecord,
} from "./topologyRecords";
import type { ToolContext } from "./types";

const KINDS = [
  "boundary",
  "component",
  "flow",
  "control",
  "threat",
  "attack-path",
] as const;

const COLLECTION = {
  boundary: "boundaries",
  component: "components",
  flow: "flows",
  control: "controls",
  threat: "threats",
  "attack-path": "attackPaths",
} as const;

/** Above this many characters of full records, the index is returned instead. */
const FULL_RECORDS_LIMIT = 60_000;

const BOOKKEEPING = new Set(["sessionId", "recordedAt", "recordedSeq"]);

type Entry = { kind: RecordKind; record: TopologyRecord };

const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.map(String) : v == null ? [] : [String(v)];

function label(kind: RecordKind, r: TopologyRecord): string {
  if (kind === "flow") return `${r.from} → ${r.to}: ${r.label}`;
  return String(kind === "threat" || kind === "attack-path" ? r.title : r.name);
}

/** The names of the boundaries, components and controls a record is or points at. */
function names(kind: RecordKind, r: TopologyRecord): string[] {
  switch (kind) {
    case "boundary":
      return strings(r.name).concat(strings(r.parent));
    case "component":
      return strings(r.name).concat(strings(r.boundary), strings(r.usedBy));
    case "flow":
      return strings(r.from).concat(strings(r.to));
    case "control":
      return strings(r.name).concat(strings(r.appliesTo));
    case "threat":
      return strings(r.component).concat(strings(r.controls));
    case "attack-path":
      return [];
  }
}

function indexLine(kind: RecordKind, r: TopologyRecord): string {
  const where =
    kind === "component"
      ? ` (${r.kind}, in ${r.boundary}, ${r.exposure})`
      : kind === "control"
        ? ` (${r.kind}, on ${strings(r.appliesTo).join(", ")})`
        : kind === "threat"
          ? ` (${r.severity}, on ${r.component})`
          : kind === "attack-path"
            ? ` (${r.actor}, to ${r.crownJewel})`
            : kind === "boundary"
              ? ` (${r.kind}${r.parent ? `, in ${r.parent}` : ""})`
              : "";
  return `${label(kind, r)}${where}${kind === "flow" ? "" : ` [${r.id}]`}`;
}

function withoutBookkeeping(r: TopologyRecord): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(r).filter(([k]) => !BOOKKEEPING.has(k)),
  );
}

export function readRecords(ctx: ToolContext) {
  return tool({
    description: `Read the topology records documented in this run so far, by you and by every other agent working on it: boundaries, components, flows, controls, threats and attack paths.

With no arguments you get an index: every record's name, with where it sits and its id in brackets (update_record takes that id). Pass about with the exact name of a boundary, component or control to get the full records that are it or refer to it: a component comes with the flows in and out of it, the controls on it and its threats. Pass kind to keep one kind of record. When the full records you asked for are too large to return at once, you get their index instead; narrow with about or kind and ask again.

Read before you write: the records a goal names, the flows and controls around a component before you threat-model it, and the threats already on it so you do not document one twice.`,
    inputSchema: z.object({
      kind: z.enum(KINDS).optional().describe("Keep only this kind of record."),
      about: z
        .string()
        .optional()
        .describe(
          "Exact name of a boundary, component or control. Returns that record and every record that refers to it, in full.",
        ),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async ({ kind, about }) => {
      const topology = loadTopology(ctx.session.rootPath);
      const all: Entry[] = KINDS.flatMap((k) =>
        topology[COLLECTION[k]].map((record) => ({ kind: k, record })),
      );
      const wanted = about?.trim().toLowerCase();
      const selected = all.filter(
        (e) =>
          (!kind || e.kind === kind) &&
          (!wanted ||
            names(e.kind, e.record).some((n) => n.toLowerCase() === wanted)),
      );
      const counts = Object.fromEntries(
        KINDS.map((k) => [k, selected.filter((e) => e.kind === k).length]),
      );
      const index = () =>
        Object.fromEntries(
          KINDS.map((k) => [
            COLLECTION[k],
            selected
              .filter((e) => e.kind === k)
              .map((e) => indexLine(k, e.record)),
          ]).filter(([, lines]) => lines.length),
        );

      if (wanted && !selected.length)
        return {
          success: true,
          counts,
          message: all.length
            ? `No record is named or refers to "${about}". Call read_records with no arguments for the names in use.`
            : "Nothing has been documented in this run yet.",
        };
      if (!wanted && !kind) return { success: true, counts, index: index() };

      const records = selected.map((e) => ({
        recordKind: e.kind,
        ...withoutBookkeeping(e.record),
      }));
      if (JSON.stringify(records).length > FULL_RECORDS_LIMIT)
        return {
          success: true,
          counts,
          index: index(),
          message:
            "These records are too large to return in full at once, so this is their index. Narrow with about (and kind) and ask again.",
        };
      return { success: true, counts, records };
    },
  });
}
