import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { tool } from "ai";
import { z } from "zod";
import { type RunFacts, trackRunFacts } from "../harness/runFacts";
import { isSandboxed } from "./backends/resolve";
import {
  readDocumentedTopology,
  reviewTopologyRecords,
} from "./documentTopology";
import { topologyToMermaid } from "./topologyMermaid";
import { loadTopology } from "./topologyRecords";
import type { ToolContext } from "./types";
import { foundationRecords } from "./verifyRecords";

interface OpenWork {
  issue: string;
  fix: string;
  /** Left open with a reason, it keeps the report from being `complete`. */
  unfinished: boolean;
}

/** What the run itself shows is unfinished: workers still running or failed, and a last wave that was still adding records. */
function openWork(ctx: ToolContext, facts: RunFacts | undefined): OpenWork[] {
  const open: OpenWork[] = [];
  const parentId = ctx.subagentId ?? ctx.session.id;
  for (const child of ctx.subagentSpawner?.liveChildren?.(parentId) ?? [])
    open.push({
      issue: `worker running: ${child.name ?? child.childId}`,
      fix: "Wait for its completion, or stop it, before the report.",
      unfinished: true,
    });
  const checked = loadTopology(ctx.session.rootPath);
  for (const record of [
    checked.boundaries,
    checked.components,
    checked.flows,
    checked.controls,
  ].flat()) {
    const check = record.check as
      | { verdict?: string; reason?: string }
      | undefined;
    if (check?.verdict === "contradicted")
      open.push({
        issue: `contradicted: ${record.name ?? `${record.from} → ${record.to}`}`,
        fix: `A verifier found this record false: ${check.reason} Correct it or retire it.`,
        unfinished: true,
      });
  }
  const waves = facts?.waves() ?? [];
  for (const worker of waves.flat().filter((w) => w.failed))
    open.push({
      issue: `worker failed: ${worker.subagentId}`,
      fix: "Hand its goal to a new worker, or name it in limitations with what was left undone.",
      unfinished: true,
    });
  const topology = loadTopology(ctx.session.rootPath);
  const authors = [
    topology.boundaries,
    topology.components,
    topology.flows,
    topology.controls,
    topology.threats,
  ]
    .flat()
    .map((r) => String(r.createdBy ?? ""));
  const added = (wave: readonly { subagentId: string }[]) =>
    authors.filter((a) => a && wave.some((w) => w.subagentId === a)).length;
  // Workers from a tool whose workers never write records (a verifier) say nothing about whether the search is exhausted.
  const writers = new Set(
    waves.flatMap((wave) =>
      wave.filter((w) => added([w]) > 0).map((w) => w.spawnedBy),
    ),
  );
  const last = waves.findLast((wave) =>
    wave.some((w) => writers.has(w.spawnedBy)),
  );
  const count = last ? added(last) : 0;
  if (count)
    open.push({
      issue: `last wave added records: ${count}`,
      fix: "The work was still turning up new records when it stopped. Send workers after what that wave opened up until a wave adds none, or name this in limitations with what was not followed up.",
      unfinished: true,
    });
  return open;
}

/** Limits a reader should know that the run can state for itself, whatever the agent reports. */
function observedLimitations(
  ctx: ToolContext,
  facts: RunFacts | undefined,
): string[] {
  const out: string[] = [];
  // This tool refusing a report is the gate working, not a capability the run lacked.
  for (const [name, { total, failed }] of Object.entries(
    facts?.toolCalls() ?? {},
  ))
    if (failed === total && name !== "create_attack_surface_report")
      out.push(
        `${name} failed on every call (${total}); nothing in the map rests on it.`,
      );
  const topology = loadTopology(ctx.session.rootPath);
  const sources = (r: Record<string, unknown>) =>
    (Array.isArray(r.evidence) ? r.evidence : []).map((e) =>
      String((e as { source?: unknown }).source),
    );
  const records = [
    topology.boundaries,
    topology.components,
    topology.flows,
    topology.controls,
    topology.threats,
  ].flat();
  if (records.length && !records.some((r) => sources(r).includes("cloud")))
    out.push(
      "No record cites cloud inventory; infrastructure facts rest on source and inference.",
    );
  const unseen = topology.threats.filter(
    (t) => t.controlState === "holds" && !sources(t).includes("observed"),
  ).length;
  if (unseen)
    out.push(
      `${unseen} threat(s) say their controls hold without an observed response; that is read from source, not seen.`,
    );
  const unknown = topology.threats.filter(
    (t) => t.controlState === "unknown",
  ).length;
  if (unknown)
    out.push(
      `${unknown} threat(s) have controls whose effect is unknown until tested.`,
    );
  const verdict = (r: Record<string, unknown>) =>
    (r.check as { verdict?: string } | undefined)?.verdict;
  const foundations = foundationRecords(topology).map((e) => e.record);
  const unchecked = foundations.filter((r) => !verdict(r)).length;
  if (unchecked)
    out.push(
      `${unchecked} of ${foundations.length} boundaries, controls and boundary-crossing flows were not checked by an independent verifier.`,
    );
  const unsettled = records.filter((r) => verdict(r) === "inconclusive");
  if (unsettled.length)
    out.push(
      `A verifier could not settle ${unsettled.length} record(s) from their cited sources: ${unsettled.map((r) => r.name ?? `${r.from} → ${r.to}`).join("; ")}.`,
    );
  if (!ctx.credentialReferences?.length)
    out.push("No credentials were supplied; nothing was checked signed in.");
  return out;
}

/**
 * Factory for the `create_attack_surface_report` tool.
 *
 * Writes the final attack-surface report to the session directory
 * and fires persistence callbacks.
 */
export function createAttackSurfaceReport(ctx: ToolContext) {
  const facts = ctx.eventBus
    ? trackRunFacts(ctx.eventBus, ctx.subagentId)
    : undefined;
  return tool({
    description: `Provide attack surface analysis results to the orchestrator agent.

Call this at the END of your analysis with:
- Summary statistics
- Discovered assets (simple list)
- ALL targets for deep testing with objectives. Do not prioritize any targets, optimize for breadth of testing.
- Key findings

The report is refused while review_topology still reports issues, while a worker is still running, and while a worker failed, a verifier's contradiction stands or the last wave of workers was still adding records. Resolve them and call again. For one you cannot resolve, copy its issue text into limitations with the reason; it is written into the report as a known gap. A worker still running cannot be left open.

outcome says how the analysis ended: complete only when nothing was left open; incomplete when work was left undone, which is refused while the map has no threats at all; blocked when something outside your control stopped it. The report also records what the run itself shows (tools that failed on every call, evidence that was never available), so do not restate those.`,
    inputSchema: z.object({
      summary: z
        .object({
          totalAssets: z.number(),
          totalDomains: z.number(),
          analysisComplete: z
            .boolean()
            .describe("Set from outcome when the report is written."),
        })
        .describe("Summary statistics"),
      outcome: z
        .enum(["complete", "incomplete", "blocked"])
        .describe(
          "complete: nothing left open. incomplete: work was left undone, named in limitations. blocked: something outside your control stopped the analysis, named in limitations.",
        ),
      discoveredAssets: z
        .array(z.string())
        .describe(
          "List of discovered assets with descriptions. Format: 'example.com - Web server (nginx) - Ports 80,443'",
        ),
      targets: z
        .array(
          z.object({
            target: z.string().describe("Target URL, IP, or domain"),
            objective: z.string().describe("Pentest objective for this target"),
            rationale: z
              .string()
              .describe("Why this target needs deep testing"),
          }),
        )
        .describe("ALL targets for deep penetration testing"),
      keyFindings: z.preprocess(
        (val) => (Array.isArray(val) ? val : [val]),
        z
          .array(z.string())
          .describe(
            "Key findings from reconnaissance. Format: '[SEVERITY] Finding description'",
          ),
      ),
      limitations: z
        .array(
          z.object({
            issue: z
              .string()
              .describe(
                "The issue as review_topology or a refused report gives it.",
              ),
            reason: z
              .string()
              .min(1)
              .describe(
                "Why it cannot be resolved in this run, and what a reader of the map should not rely on because of it.",
              ),
          }),
        )
        .optional()
        .describe(
          "Issues left open, each with its reason. Not a way to skip an issue you can resolve.",
        ),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async (results) => {
      const key = (text: string) =>
        text.toLowerCase().replace(/\s+/g, " ").trim();
      const explained = new Set(
        (results.limitations ?? []).map((l) => key(l.issue)),
      );
      const work = openWork(ctx, facts);
      const open = [
        ...reviewTopologyRecords(ctx)
          .filter((i) => i.blocking)
          .map(({ check, subject, fix }) => ({
            issue: `${check}: ${subject}`,
            fix,
          })),
        ...work,
      ].filter(
        (i) =>
          i.issue.startsWith("worker running: ") ||
          !explained.has(key(i.issue)),
      );
      if (open.length)
        return {
          success: false,
          issues: open.map(({ issue, fix }) => ({ issue, fix })),
          message: `No report was written: ${open.length} issue(s) are open. Resolve each one, then call create_attack_surface_report again. For one you cannot resolve, copy its issue text into limitations with the reason.`,
        };
      if (results.outcome === "complete" && work.length)
        return {
          success: false,
          issues: work.map(({ issue, fix }) => ({ issue, fix })),
          message:
            "No report was written: outcome cannot be complete with work left open. Finish the work, or report it as incomplete or blocked.",
        };
      const unstarted = reviewTopologyRecords(ctx).filter(
        (i) => i.check === "no-threats",
      );
      if (
        results.outcome === "incomplete" &&
        unstarted.length &&
        !loadTopology(ctx.session.rootPath).threats.length
      )
        return {
          success: false,
          issues: unstarted.map(({ check, subject, fix }) => ({
            issue: `${check}: ${subject}`,
            fix,
          })),
          message:
            "No report was written: the map has no threats, so threat modeling was not started, and incomplete is for work that was started and stopped short. Plan the threat model from the map as it stands and hand it to workers; unverified records go into their goals as open questions. If something outside your control stops that, report blocked and name it.",
        };
      const report = {
        ...results,
        summary: {
          ...results.summary,
          analysisComplete: results.outcome === "complete",
        },
        run: {
          toolCalls: facts?.toolCalls() ?? {},
          limitations: observedLimitations(ctx, facts),
        },
      };
      const resultsPath = join(
        ctx.session.rootPath,
        "attack-surface-results.json",
      );
      writeFileSync(resultsPath, JSON.stringify(report, null, 2));
      const topology = readDocumentedTopology(ctx.session.rootPath);
      const diagramPath = topology.components.length
        ? join(ctx.session.rootPath, "topology.mmd")
        : undefined;
      if (diagramPath)
        writeFileSync(
          diagramPath,
          topologyToMermaid(topology, { controls: true }),
        );

      return {
        success: true,
        ...(isSandboxed(ctx)
          ? {}
          : { resultsPath, ...(diagramPath ? { diagramPath } : {}) }),
        summary: report.summary,
        outcome: report.outcome,
        limitations: report.run.limitations,
        message: `Attack surface analysis complete. ${results.summary.totalAssets} assets identified for penetration testing.`,
      };
    },
  });
}
