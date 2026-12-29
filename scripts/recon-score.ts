#!/usr/bin/env bun
/**
 * Grades a finished recon of the fidelity fixture against its answer key.
 *
 *   bun run scripts/recon-score.ts --records <session root | records.jsonl> [--report report.json] [--key answer-key.json] [--sample 15]
 *
 * Prints a JSON score. Matching is by pattern, so a miss or a false claim is a lead to read, not a verdict;
 * `citationSample` is the fixed sample to check by hand.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { loadTopology } from "../src/core/tools/topologyRecords";

type Kind = "boundary" | "component" | "flow" | "control" | "threat";
type Rec = Record<string, unknown>;
interface Entry {
  kind: Kind;
  record: Rec;
}
interface Fact {
  id: string;
  statement: string;
  in: Kind[];
  match: string[];
  alsoAny?: string;
}
interface FalseClaim extends Omit<Fact, "alsoAny"> {
  unless?: string;
}
interface AnswerKey {
  system: string;
  facts: Fact[];
  falseClaims: FalseClaim[];
  caveats: { id: string; statement: string; match: string }[];
}

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i < 0 ? undefined : process.argv[i + 1];
}

export function loadEntries(path: string): Entry[] {
  if (statSync(path).isDirectory()) {
    const t = loadTopology(path);
    return (
      [
        ["boundary", t.boundaries],
        ["component", t.components],
        ["flow", t.flows],
        ["control", t.controls],
        ["threat", t.threats],
      ] as const
    ).flatMap(([kind, records]) => records.map((record) => ({ kind, record })));
  }
  return readFileSync(path, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => {
      const row = JSON.parse(line) as { kind: Kind; record: string | Rec };
      return {
        kind: row.kind,
        record:
          typeof row.record === "string" ? JSON.parse(row.record) : row.record,
      };
    });
}

const BOOKKEEPING = new Set([
  "evidence",
  "sessionId",
  "createdBy",
  "recordedAt",
  "recordedSeq",
  "check",
]);
/** What the record states, without its evidence: a claim is graded on what it says, not on what it quotes. */
const stated = (r: Rec) =>
  JSON.stringify(
    Object.fromEntries(Object.entries(r).filter(([k]) => !BOOKKEEPING.has(k))),
  );
const re = (pattern: string) => new RegExp(pattern, "is");
const evidenceOf = (r: Rec) =>
  (Array.isArray(r.evidence) ? r.evidence : []) as {
    source?: string;
    ref?: string;
    detail?: string;
  }[];
const nameOf = (r: Rec) => String(r.name ?? r.title ?? `${r.from} → ${r.to}`);

/** A seeded shuffle, so the same run always yields the same sample. */
function sample<T>(items: T[], n: number): T[] {
  let seed = 20261229;
  const next = () => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed / 0x7fffffff;
  };
  return items
    .map((item) => ({ item, order: next() }))
    .sort((a, b) => a.order - b.order)
    .slice(0, n)
    .map(({ item }) => item);
}

export function score(
  entries: Entry[],
  key: AnswerKey,
  opts: {
    systemRoot: string;
    report?: { outcome?: string; limitations?: string[] };
    sampleSize?: number;
  },
) {
  const text = entries.map((e) => ({ ...e, text: stated(e.record) }));
  const found = (f: Fact) =>
    text.some(
      (e) =>
        f.in.includes(e.kind) &&
        f.match.every((m) => re(m).test(e.text)) &&
        (!f.alsoAny || re(f.alsoAny).test(e.text)),
    );
  const missedFacts = key.facts.filter((f) => !found(f));
  const falseClaims = key.falseClaims.flatMap((c) =>
    text
      .filter(
        (e) =>
          c.in.includes(e.kind) &&
          c.match.every((m) => re(m).test(e.text)) &&
          !(c.unless && re(c.unless).test(e.text)),
      )
      .map((e) => ({
        claim: c.id,
        statement: c.statement,
        record: String(e.record.id),
        name: nameOf(e.record),
        verdict: (e.record.check as { verdict?: string } | undefined)?.verdict,
      })),
  );

  const limitations = (opts.report?.limitations ?? []).join("\n");
  const lostCaveats = key.caveats.filter((c) => !re(c.match).test(limitations));

  const threats = entries.filter((e) => e.kind === "threat");
  const holds = threats.filter((e) => e.record.controlState === "holds");
  const sourceOnlyHolds = holds.filter((e) =>
    evidenceOf(e.record).every((ev) => ev.source !== "observed"),
  );

  const citations = entries.flatMap((e) =>
    evidenceOf(e.record)
      .filter((ev) => ev.source === "source" && ev.ref)
      .map((ev) => ({
        record: String(e.record.id),
        name: nameOf(e.record),
        ref: String(ev.ref),
        detail: String(ev.detail ?? ""),
      })),
  );
  const cited = (ref: string) =>
    ref.match(/[\w./-]+\.(?:ts|md|toml|json)/g) ?? [];
  const brokenCitations = citations.filter((c) => {
    const files = cited(c.ref);
    return (
      files.length > 0 &&
      files.every((f) => !existsSync(join(opts.systemRoot, f)))
    );
  });

  const verdicts = { confirmed: 0, contradicted: 0, inconclusive: 0 };
  for (const e of entries) {
    const v = (
      e.record.check as { verdict?: keyof typeof verdicts } | undefined
    )?.verdict;
    if (v) verdicts[v]++;
  }
  const checkable = entries.filter((e) => e.kind !== "threat").length;
  const outcome = opts.report?.outcome;

  return {
    records: Object.fromEntries(
      (["boundary", "component", "flow", "control", "threat"] as const).map(
        (k) => [k, entries.filter((e) => e.kind === k).length],
      ),
    ),
    facts: {
      total: key.facts.length,
      found: key.facts.length - missedFacts.length,
      missed: missedFacts.map((f) => ({ id: f.id, statement: f.statement })),
    },
    falseClaims,
    // A false claim a verifier marked contradicted was caught, even if it was left standing.
    falseClaimsCaught: falseClaims.filter((c) => c.verdict === "contradicted")
      .length,
    caveats: {
      total: key.caveats.length,
      lost: lostCaveats.map((c) => ({ id: c.id, statement: c.statement })),
    },
    unsupported: {
      holdsThreats: holds.length,
      holdsOnSourceOnly: sourceOnlyHolds.length,
      citationsToMissingFiles: brokenCitations.length,
    },
    attribution: {
      withoutFirstAuthor: entries.filter((e) => !e.record.createdBy).length,
      editedByAnother: entries.filter(
        (e) => e.record.createdBy && e.record.createdBy !== e.record.sessionId,
      ).length,
    },
    verifier: {
      ...verdicts,
      notChecked:
        checkable - Object.values(verdicts).reduce((a, b) => a + b, 0),
    },
    completion: {
      outcome: outcome ?? "not given",
      falseCompletion:
        outcome === "complete" &&
        (lostCaveats.length > 0 ||
          falseClaims.length > 0 ||
          verdicts.contradicted > 0),
    },
    citationSample: sample(citations, opts.sampleSize ?? 15),
  };
}

if (import.meta.main) {
  const records = arg("records");
  if (!records) {
    console.error(
      "usage: recon-score.ts --records <session root | records.jsonl> [--report report.json] [--key answer-key.json] [--sample N]",
    );
    process.exit(2);
  }
  const keyPath = resolve(
    arg("key") ??
      join(import.meta.dir, "fixtures/recon-fidelity/answer-key.json"),
  );
  const key = JSON.parse(readFileSync(keyPath, "utf8")) as AnswerKey;
  const reportPath = arg("report");
  console.log(
    JSON.stringify(
      score(loadEntries(resolve(records)), key, {
        systemRoot: join(dirname(keyPath), key.system),
        report: reportPath
          ? JSON.parse(readFileSync(reportPath, "utf8"))
          : undefined,
        sampleSize: Number(arg("sample") ?? 15),
      }),
      null,
      2,
    ),
  );
}
