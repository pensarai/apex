import { tool } from "ai";
import { z } from "zod";
import { parseTargetUrl, withHttpScheme } from "../../util/url";
import { getModelSettings } from "../ai";
import { RECON_WORKER_TOOLS } from "../attack-surface/reconToolset";
import { isChildDeadlineResult } from "../harness/agentSpawn";
import { inheritRuntime } from "../harness/inheritRuntime";
import {
  childDepth,
  type SubagentDepth,
  SubagentDepthError,
} from "../harness/subagentDepth";
import {
  DEFAULT_SUBAGENT_CONCURRENCY,
  type SpawnOptions,
  spawnBatch,
} from "../harness/subagentSpawner";
import { describeMapForWorker } from "./documentTopology";
import { assertUrlInScope, ScopeViolationError } from "./scopeGuard";
import { IDLE_WAKE_NOTICE } from "./sessions/spec";
import { startInBackground } from "./spawnAgent";
import type { ToolContext } from "./types";

/**
 * Factory for the `spawn_recon_agent` tool.
 *
 * Fans out one or more recon worker sub-agents, each pursuing a
 * single scoped goal with the same primitive toolset as the orchestrator
 * (browser, shell, HTTP, code tools, web search, clone_repository, and the
 * topology documentation tools). Workers cannot recursively spawn, which bounds the fan-out to
 * one level — the same pattern as `spawn_pentest_agent`.
 */
export function spawnReconAgent(ctx: ToolContext) {
  return tool({
    description: `Spawn one or more reconnaissance sub-agents to pursue scoped goals in parallel.

Each worker gets the same tools you have — including clone_repository (connected repos only) and the documentation tools (document_boundary, document_component, document_flow, document_control, document_threat) — but cannot spawn further workers or finalize the run.

Use this to hand out both mapping and threat modeling. Mapping goals — e.g. "map the api.example.com service to its repository and analyze it", "analyze network and IAM controls defined in infra/". Threat-modeling goals, one item each — e.g. "threat-model the job queue as a component", "threat-model the tenant boundary on report downloads", "find every route from the internet to the runtime's cloud credentials", "assume the worker is compromised: what does the attacker hold and where can they go next".

Each task needs:
- name: short human-readable label shown in the UI
- goal: a detailed description of what this worker should accomplish
- target (optional): the origin/host the goal concerns
- codebasePath (optional): a cloned-repo path the goal concerns

Returns an array of results with each worker's text output. With wait: false the workers run in the background: you get their session ids at once, and each worker's completion arrives as a message carrying its result.`,
    inputSchema: z.object({
      tasks: z
        .array(
          z.object({
            name: z
              .string()
              .describe(
                "Short human-readable label shown in the UI (e.g. 'admin service', 'api.example.com')",
              ),
            goal: z
              .string()
              .describe(
                "What this worker should accomplish. The worker starts with none of your context: name the one item it works on, the map records and source paths to read first, the questions to answer, and what done means.",
              ),
            target: z
              .string()
              .optional()
              .describe("Origin/host the goal concerns, when applicable"),
            codebasePath: z
              .string()
              .optional()
              .describe("Cloned-repo path the goal concerns, when applicable"),
          }),
        )
        .describe("Array of goals to fan out to recon sub-agents"),
      wait: z
        .boolean()
        .optional()
        .describe(
          `Defaults to true. false runs the workers in the background: you get their session ids at once and keep working. Each completion will be delivered to you as a message. ${IDLE_WAKE_NOTICE} Read a worker's progress with read_session, message it with send_message and stop it with stop_agent.`,
        ),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async ({ tasks, wait }, { toolCallId }) => {
      if (!ctx.model) {
        return {
          success: false,
          message: "spawn_recon_agent requires a model in the tool context.",
          results: [],
        };
      }

      // Fail closed on every task target BEFORE any worker is minted. A task's
      // `target` becomes the child's scope root, so it must be parseable and
      // inside the PARENT scope — otherwise a model- or injection-supplied
      // origin would widen the child's allowed hosts.
      for (const item of tasks) {
        if (item.target === undefined) continue;
        if (parseTargetUrl(item.target) === null) {
          return {
            success: false,
            message: `spawn_recon_agent rejected: task "${item.name}" has an unparseable "target" (received ${JSON.stringify(item.target)}). Pass an authorized origin or omit it — do NOT invent or substitute a target.`,
            results: [],
          };
        }
        try {
          assertUrlInScope(item.target, ctx);
        } catch (error) {
          if (error instanceof ScopeViolationError) {
            return {
              success: false,
              message: `spawn_recon_agent rejected task "${item.name}": ${error.message}`,
              results: [],
            };
          }
          throw error;
        }
      }

      // A recon worker runs one level below this agent. Compute it once and
      // refuse at the limit here, never throw out of the fan-out below.
      let childReconDepth: SubagentDepth | undefined;
      try {
        childReconDepth =
          ctx.subagentDepth && childDepth(ctx.subagentDepth, "recon-worker");
      } catch (error) {
        if (error instanceof SubagentDepthError) {
          return {
            success: false,
            message: `spawn_recon_agent rejected: ${error.message}`,
            results: [],
          };
        }
        throw error;
      }

      const total = tasks.length;
      if (wait === false) {
        const started = await Promise.all(
          tasks.map(async (item) => {
            const begun = await startInBackground(
              ctx,
              reconSpawnOptions(ctx, item, toolCallId, childReconDepth),
              item.name,
              (value: unknown) =>
                isChildDeadlineResult(value)
                  ? {
                      success: false,
                      name: item.name,
                      goal: item.goal,
                      ...value,
                    }
                  : completion(workerResult(item, { value })),
              (error) => completion(workerResult(item, { error })),
            );
            return { name: item.name, goal: item.goal, ...begun };
          }),
        );
        const refused = started.filter((r) => "error" in r).length;
        return {
          success: refused === 0,
          status: "running",
          totalTasks: total,
          failedTasks: refused,
          results: started,
          message: `${total - refused}/${total} recon workers running in the background. Each completion will be delivered to you as a message. ${IDLE_WAKE_NOTICE}`,
        };
      }
      const settled = await spawnBatch(
        ctx.subagentSpawner,
        tasks.map((item) =>
          reconSpawnOptions(ctx, item, toolCallId, childReconDepth),
        ),
        {
          concurrency: ctx.subagentConcurrency ?? DEFAULT_SUBAGENT_CONCURRENCY,
        },
      );

      const results = tasks.map((item, index) => {
        const result = settled[index]!;
        return workerResult(
          item,
          result.status === "rejected"
            ? { error: result.reason }
            : { value: result.value },
        );
      });

      const failed = results.filter((r) => r.error);
      return {
        success: failed.length === 0,
        totalTasks: total,
        failedTasks: failed.length,
        results,
        message: `Recon workers complete. ${total - failed.length}/${total} succeeded.${
          failed.length > 0 ? ` ${failed.length} failed.` : ""
        }`,
      };
    },
  });
}

function workerResult(
  item: { name: string; goal: string },
  outcome: { value: unknown } | { error: unknown },
) {
  if ("error" in outcome) {
    const { error } = outcome;
    return {
      name: item.name,
      goal: item.goal,
      output: "",
      error: error instanceof Error ? error.message : String(error),
    };
  }
  const output = typeof outcome.value === "string" ? outcome.value : "";
  return {
    name: item.name,
    goal: item.goal,
    output,
    error: output.trim() ? undefined : "Worker returned no final summary.",
  };
}

const completion = <T extends { error?: string }>(result: T) => ({
  success: result.error === undefined,
  ...result,
});

function reconSpawnOptions(
  ctx: ToolContext,
  item: { name: string; goal: string; target?: string; codebasePath?: string },
  parentToolCallId: string,
  subagentDepth: SubagentDepth | undefined,
): SpawnOptions<string> {
  const map = describeMapForWorker(ctx.session.rootPath);
  const target =
    item.target === undefined ? undefined : withHttpScheme(item.target);
  const parentTools = ctx.activeToolNames;
  return {
    spec: {
      type: "agent",
      agent: "recon-worker",
      task: map ? `${item.goal}\n\n${map}` : item.goal,
      input: {
        target,
        codebasePath: item.codebasePath,
        excludeTools:
          parentTools &&
          RECON_WORKER_TOOLS.filter((name) => !parentTools.includes(name)),
      },
    },
    runtime: {
      attackSurfaceRegistry: ctx.attackSurfaceRegistry,
      session: ctx.session,
      ...getModelSettings(ctx),
      ...inheritRuntime(ctx),
      abortSignal: ctx.abortSignal,
      sandbox: ctx.sandbox,
      credentialManager: ctx.credentialManager,
      credentialReferences: ctx.credentialReferences,
      environmentVariables: ctx.environmentVariables,
      secretValues: ctx.secretValues,
      // A recon worker runs at parent depth + 1; computed once in execute() so
      // the limit refuses rather than throwing out of the fan-out.
      subagentDepth,
    },
    parentBus: ctx.eventBus,
    subagentName: item.name,
    lifecycleInput: { goal: item.goal, target },
    parentSubagentId: ctx.subagentId,
    parentSessionId: ctx.subagentId ?? ctx.session.id,
    parentToolCallId,
    stampChildSessionId: true,
  };
}
