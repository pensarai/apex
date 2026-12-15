import { tool } from "ai";
import { z } from "zod";
import { getModelSettings } from "../ai";
import { FindingsRegistry } from "../findings/registry";
import {
  AgentSpawnError,
  isChildDeadlineResult,
  resolveAgentSpawn,
} from "../harness/agentSpawn";
import { inheritRuntime } from "../harness/inheritRuntime";
import type { AnyAgentConfig } from "../registry/agentConfig";
import { assertUrlInScope, ScopeViolationError } from "./scopeGuard";
import { workerInheritsGrpc } from "./spawnPentestAgent";
import type { ToolContext } from "./types";

// A field with no JSON Schema form, such as an in-process adapter, shows as any value.
const JSON_SCHEMA_OPTIONS = { io: "input", unrepresentable: "any" } as const;

/**
 * The `input` field the model sees: the spawnable agents' own input schemas
 * (any of them when several take input), optional only when some agent takes
 * none. A generic record would reach the model as an object that allows no
 * keys. The value passes through unparsed: only the selected agent's schema
 * validates it, so another agent's schema cannot strip its fields.
 */
function spawnInputSchema(
  agents: readonly AnyAgentConfig[],
): z.ZodType | undefined {
  const schemas = agents.flatMap((agent) => {
    if (!agent.input) return [];
    const { $schema: _, ...schema } = z.toJSONSchema(agent.input, {
      ...JSON_SCHEMA_OPTIONS,
      target: "draft-7",
    });
    return [schema];
  });
  if (schemas.length === 0) return undefined;
  const shown = {
    ...(schemas.length === 1 ? schemas[0] : { anyOf: schemas }),
    description: "The agent's input fields",
  };
  return agents.some((agent) => !agent.input)
    ? z.unknown().optional().meta(shown)
    : z.unknown().meta(shown);
}

/** The run's application context joins the parent-written `context` of any child whose input takes one. */
function withApplicationContext(
  config: AnyAgentConfig,
  input: unknown,
  applicationContext: string | undefined,
): unknown {
  if (
    !applicationContext ||
    !(config.input instanceof z.ZodObject) ||
    !("context" in config.input.shape)
  )
    return input;
  const fields = (input ?? {}) as Record<string, unknown>;
  const own = typeof fields.context === "string" ? fields.context : undefined;
  return {
    ...fields,
    context: [applicationContext, own].filter(Boolean).join("\n\n"),
  };
}

function describeAgent(config: AnyAgentConfig): string {
  const input = config.input
    ? ` Input: ${JSON.stringify(z.toJSONSchema(config.input, JSON_SCHEMA_OPTIONS))}`
    : " Takes no input.";
  return `- ${config.name}: ${config.description}${input}`;
}

/**
 * Factory for the `spawn_agent` tool: runs one agent from the owning config's
 * `agents` list on a task and waits for its result. Only offered when that
 * list is non-empty.
 */
export function spawnAgent(ctx: ToolContext) {
  const agents = ctx.spawnableAgents ?? [];
  const names = agents.map((agent) => agent.name) as [string, ...string[]];
  const byName = new Map(agents.map((agent) => [agent.name, agent]));
  const inputSchema = spawnInputSchema(agents);

  return tool({
    description: `Run another agent on one task and wait for its result.

The agent's tools, prompt and limits come from its own configuration; you choose only the task and its input. An agent that stops at its time budget returns what it saved and a message saying so.

Agents you can run:
${agents.map(describeAgent).join("\n")}`,
    inputSchema: z.object({
      agent: z.enum(names).describe("Which agent to run"),
      name: z
        .string()
        .describe(
          "Short human-readable label for this sub-agent shown in the UI (e.g. 'SQLi /api/users', 'IDOR orders', 'Final chain & explore').",
        ),
      task: z
        .string()
        .min(1)
        .describe("Detailed description of what the agent should accomplish"),
      ...(inputSchema && { input: inputSchema }),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async (
      {
        agent,
        name,
        task,
        input: requested,
      }: { agent: string; name: string; task: string; input?: unknown },
      { toolCallId, abortSignal: callSignal },
    ) => {
      const signal =
        callSignal && ctx.abortSignal
          ? AbortSignal.any([ctx.abortSignal, callSignal])
          : (callSignal ?? ctx.abortSignal);
      const config = byName.get(agent);
      if (!config) {
        return {
          success: false,
          agent,
          error: `Agent "${agent}" is not one this agent may spawn.`,
        };
      }
      const input = withApplicationContext(
        config,
        requested,
        ctx.applicationContext,
      );
      let target: string | undefined;
      try {
        target = resolveAgentSpawn(config, { task, input }).target;
        if (target !== undefined) assertUrlInScope(target, ctx);
      } catch (error) {
        if (
          error instanceof AgentSpawnError ||
          error instanceof ScopeViolationError
        ) {
          return { success: false, agent, error: error.message };
        }
        throw error;
      }

      // Same sharing as spawn_pentest_agent: one findings registry for the
      // run, the parent's browser in local mode, gRPC only for the same method.
      const findingsRegistry =
        ctx.findingsRegistry ??
        (config.tools.includes("document_vulnerability")
          ? FindingsRegistry.fromDirectory(ctx.session.findingsPath, {
              reasoning: ctx.reasoning,
              model: ctx.model,
              authConfig: ctx.authConfig,
              abortSignal: signal,
              sessionId: ctx.session.id,
            })
          : undefined);

      let subagentId = "";
      let output = "";
      try {
        const result = await ctx.subagentSpawner.spawn<unknown>({
          spec: { type: "agent", agent, task, input },
          runtime: {
            findingPolicy: ctx.findingPolicy,
            session: ctx.session,
            ...getModelSettings(ctx),
            abortSignal: signal,
            sandbox: ctx.sandbox,
            ...inheritRuntime(ctx),
            callbacks: ctx.callbacks,
            credentialManager: ctx.credentialManager,
            environmentVariables: ctx.environmentVariables,
            secretValues: ctx.secretValues,
            display: ctx.display,
            onStepFinish: ctx.onStepFinish,
            onCacheMetrics: ctx.onCacheMetrics,
            findingsRegistry,
            browserSession: ctx.sandbox ? undefined : ctx.browserSession,
            grpc:
              target !== undefined &&
              workerInheritsGrpc(target, ctx.grpc, ctx.target)
                ? ctx.grpc
                : undefined,
            systemScope: ctx.systemScope,
          },
          parentBus: ctx.eventBus,
          subagentName: name,
          lifecycleInput: { agent, task, input },
          parentSubagentId: ctx.subagentId,
          parentSessionId: ctx.subagentId ?? ctx.session.id,
          parentToolCallId: toolCallId,
          stampChildSessionId: true,
          onSpawned: (id) => {
            subagentId = id;
          },
          beforeConsume: (childBus) => {
            childBus.on("text-delta", (delta) => {
              if (!delta.subagentId || delta.subagentId === subagentId) {
                output += delta.text;
              }
            });
          },
        });
        if (isChildDeadlineResult(result)) {
          return { success: false, subagentId, ...result };
        }
        return { success: true, agent, subagentId, output, result };
      } catch (error) {
        if (signal?.aborted) throw error;
        return {
          success: false,
          agent,
          subagentId,
          output,
          error: error instanceof Error ? error.message : String(error),
        };
      }
    },
  });
}
