import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { stepCountIs } from "ai";
import { z } from "zod";
import { GENERALIZED_ATTACK_SURFACE_TOOLS } from "../../attack-surface/reconToolset";
import {
  type AttackSurfaceAnalysisResults,
  loadAttackSurfaceResults,
  type PentestTarget,
} from "../../attack-surface/types";
import {
  type ApexNames,
  defineAgentConfig,
  requireRun,
} from "../../registry/agentConfig";
import { getTaskStore } from "../../tasks";
import { writeClientArtifacts } from "../../tools/topologyRecords";
import {
  buildCredentialsBlock,
  buildGeneralizedAttackSurfacePrompt,
  GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT,
} from "./prompts";
import type {
  GeneralizedAttackSurfaceAgentInput,
  GeneralizedAttackSurfaceResult,
} from "./task";

const RECON_LEAD_SHARED_TASKS_RULE =
  "Use create_task, update_task, and list_tasks on the shared task board to coordinate recon across spawned workers, prevent duplicate probing, track blocked or pending areas, and recover coverage after compaction or continuation passes. When delegating work to a worker, create the task with ownerId omitted (unassigned) and include the returned taskId in the worker's prompt so the worker can claim and update it rather than creating a duplicate. A worker that cannot make progress sets its task to blocked and you get a message naming the task and the blocker: help it with send_message or hand the work to another worker, and if the work cannot be done leave the task blocked with the reason and report it as not completed. The tasks you created are the assignments; a task a worker created and owns is a step in its own plan. Before you finish, list the blocked tasks and account for each one.";

/** What the config reads of {@link GeneralizedAttackSurfaceAgentInput}. */
export type GeneralizedConfigInput = Pick<
  GeneralizedAttackSurfaceAgentInput,
  "target" | "excludeTools" | "continuation" | "clientArtifacts" | "updateBrief"
>;

export const generalizedAttackSurfaceConfig = defineAgentConfig<
  ApexNames,
  GeneralizedConfigInput,
  GeneralizedAttackSurfaceResult
>({
  name: "generalized-attack-surface",
  goals: true,
  description:
    "Builds an application-level threat model and pentest objectives from an origin and its repositories.",
  tools: [
    ...GENERALIZED_ATTACK_SURFACE_TOOLS,
    "create_task",
    "update_task",
    "list_tasks",
  ],
  skills: [],
  connectors: "inherit",
  input: z.object({
    target: z
      .string()
      .min(1)
      .describe("The primary origin to map: a domain, IP address or URL"),
    excludeTools: z
      .array(z.string())
      .optional()
      .describe("Tool names to drop from the roster"),
    clientArtifacts: z
      .array(
        z.object({
          id: z.string(),
          name: z.string(),
          platform: z.enum(["android", "ios"]),
          path: z
            .string()
            .describe("Location of the APK or IPA in the session workspace"),
        }),
      )
      .optional()
      .describe("Client binaries to map alongside the origins"),
  }),
  limits: { subagentConcurrency: 12 },
  prompt: {
    build: (input, run) => {
      const ctx = requireRun(run);
      const { session, credentialReferences } = ctx;
      const system = getTaskStore(ctx.subagentId ?? session.id)
        ? `${GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT}\n\n${RECON_LEAD_SHARED_TASKS_RULE}`
        : GENERALIZED_ATTACK_SURFACE_SYSTEM_PROMPT;
      return {
        system,
        task: buildGeneralizedAttackSurfacePrompt(
          [...new Set([input.target, ...session.targets])],
          session.config?.connectedRepositories ?? [],
          session.config?.prompt,
          input.continuation,
          input.updateBrief,
          buildCredentialsBlock(
            credentialReferences ?? [],
            session.config?.authenticationInstructions,
          ),
          input.clientArtifacts,
        ),
      };
    },
  },
  runEndingTools: ["create_attack_surface_report"],
  hooks: {
    setup: (input, run) => {
      const subagentFolder = join(
        run.session.rootPath,
        "subagents",
        "generalized-attack-surface",
      );
      if (!existsSync(subagentFolder)) {
        mkdirSync(subagentFolder, { recursive: true });
      }
      writeClientArtifacts(
        run.session.rootPath,
        (input.clientArtifacts ?? []).map(({ id, name, platform }) => ({
          id,
          name,
          platform,
        })),
      );
      return run;
    },
    target: (input) => input.target,
    activeTools: (input, tools) => {
      if (!input.excludeTools?.length) return tools;
      const excluded = new Set(input.excludeTools);
      return tools.filter((tool) => !excluded.has(tool));
    },
    stopWhen: () => stepCountIs(10_000),
    resolveResult: (_input, _answer, _stream, run) => {
      const root = requireRun(run).session.rootPath;
      const resultsPath = join(root, "attack-surface-results.json");
      const assetsPath = join(root, "assets");
      let results: AttackSurfaceAnalysisResults | null = null;
      let targets: PentestTarget[] = [];
      if (existsSync(resultsPath)) {
        try {
          results = loadAttackSurfaceResults(resultsPath);
          targets = results.targets || [];
        } catch {
          // Report may not have been written yet.
        }
      }
      return { results, targets, resultsPath, assetsPath };
    },
  },
});
