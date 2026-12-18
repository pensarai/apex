import { mkdirSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { tool } from "ai";
import { z } from "zod";
import { createLogger } from "../logger/structured";
import { planFilePath } from "../plan";
import { scopedLogger } from "../util/lazyLogger";
import { isSandboxed } from "./backends/resolve";
import type { ToolContext } from "./types";

const log = scopedLogger(() => createLogger("write_plan"));

const writePlanInputSchema = z.object({
  content: z.string().describe("The full markdown content of the pentest plan"),
  toolCallDescription: z
    .string()
    .describe(
      "A concise, human-readable description of what this tool call is doing (e.g., 'Writing initial pentest plan with recon findings')",
    ),
});

type WritePlanResult = {
  success: boolean;
  error: string;
  path?: string;
};

export function writePlan(ctx: ToolContext & { subagentId?: string }) {
  return tool({
    description: `Write or update the pentest plan file for this session.

The plan is stored at a fixed path in the session directory (plan.md).
Always provide the complete plan content — the file is overwritten each time.

Required plan sections:
- **Objective** — engagement goals
- **Scope** — in-scope targets, exclusions
- **Reconnaissance Findings** — tech stack, endpoints, auth mechanisms discovered
- **Attack Surface Map** — entry points ranked by exposure
- **Prioritized Attack Vectors** — ordered by impact, with endpoint, vuln class, rationale, test approach per vector
- **Testing Methodology** — concrete techniques/payloads per vector (OWASP categories)
- **Estimated Action Tiers** — anticipated T1-T5 action counts so the operator can make an informed approval`,
    inputSchema: writePlanInputSchema,
    execute: async ({ content }): Promise<WritePlanResult> => {
      const scopeId = ctx.planSubagentId ?? ctx.subagentId;
      const planPath = planFilePath(ctx.session.rootPath, scopeId);
      mkdirSync(dirname(planPath), { recursive: true });
      log.debug(`enter: contentLen=${content.length}, path=${planPath}`);
      try {
        await writeFile(planPath, content, "utf-8");
        log.debug("done");
        return {
          success: true,
          error: "",
          ...(isSandboxed(ctx) ? {} : { path: planPath }),
        };
      } catch (err: unknown) {
        log.error("write failed", err instanceof Error ? err : undefined, {
          error: String(err),
        });
        return {
          success: false,
          error: err instanceof Error ? err.message : String(err),
          ...(isSandboxed(ctx) ? {} : { path: planPath }),
        };
      }
    },
  });
}
