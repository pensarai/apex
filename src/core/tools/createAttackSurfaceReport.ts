import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { tool } from "ai";
import { z } from "zod";
import { isSandboxed } from "./backends/resolve";
import {
  readDocumentedTopology,
  reviewTopologyRecords,
} from "./documentTopology";
import { topologyToMermaid } from "./topologyMermaid";
import type { ToolContext } from "./types";

/**
 * Factory for the `create_attack_surface_report` tool.
 *
 * Writes the final attack-surface report to the session directory
 * and fires persistence callbacks.
 */
export function createAttackSurfaceReport(ctx: ToolContext) {
  return tool({
    description: `Provide attack surface analysis results to the orchestrator agent.

Call this at the END of your analysis with:
- Summary statistics
- Discovered assets (simple list)
- ALL targets for deep testing with objectives. Do not prioritize any targets, optimize for breadth of testing.
- Key findings

The report is refused while review_topology still reports issues. Resolve them and call again. For an issue you cannot resolve, name it in limitations with the reason; it is written into the report as a known gap in the map.`,
    inputSchema: z.object({
      summary: z
        .object({
          totalAssets: z.number(),
          totalDomains: z.number(),
          analysisComplete: z.boolean(),
        })
        .describe("Summary statistics"),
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
                "The issue as review_topology gives it: its check, a colon, its subject.",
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
          "review_topology issues left open, each with its reason. Not a way to skip an issue you can resolve.",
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
      const open = reviewTopologyRecords(ctx)
        .filter((i) => i.blocking)
        .filter((i) => !explained.has(key(`${i.check}: ${i.subject}`)));
      if (open.length)
        return {
          success: false,
          issues: open.map(({ check, subject, fix }) => ({
            issue: `${check}: ${subject}`,
            fix,
          })),
          message: `No report was written: ${open.length} topology issue(s) are open. Resolve each one, then call create_attack_surface_report again. For one you cannot resolve, copy its issue text into limitations with the reason.`,
        };
      const resultsPath = join(
        ctx.session.rootPath,
        "attack-surface-results.json",
      );
      writeFileSync(resultsPath, JSON.stringify(results, null, 2));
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
        summary: results.summary,
        message: `Attack surface analysis complete. ${results.summary.totalAssets} assets identified for penetration testing.`,
      };
    },
  });
}
