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
import {
  childDepth,
  type SubagentDepth,
  SubagentDepthError,
} from "../harness/subagentDepth";
import {
  type SpawnOptions,
  StoppedByParentError,
} from "../harness/subagentSpawner";
import type { AnyAgentConfig } from "../registry/agentConfig";
import { assertUrlInScope, ScopeViolationError } from "./scopeGuard";
import { workerInheritsGrpc } from "./spawnPentestAgent";
import type { ToolContext } from "./types";

const DEFAULT_SUBAGENT_CONCURRENCY = 4;
const MAX_COMPLETION_CHARS = 20_000;
/** Background starts in flight per parent, not yet in its spawner's live children. */
const startingByParent = new Map<string, number>();

// Only the free-text output is clipped; the structured result stays whole so its ids can be cited.
function clipOutput<T extends object>(payload: T): T {
  return "output" in payload && typeof payload.output === "string"
    ? { ...payload, output: payload.output.slice(0, MAX_COMPLETION_CHARS) }
    : payload;
}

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

/** A host that resolves a user-stopped blocking child rather than rejecting it returns `{ status: "stopped" }`. */
function isStoppedResult(value: unknown): value is { status: "stopped" } {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { status?: unknown }).status === "stopped"
  );
}

/** What a background child's completion message carries. */
type Completion = { success: boolean };

/**
 * Starts a child without waiting, under the parent's background cap. Its
 * completion reaches the parent's inbox as `finish` or `fail` builds it.
 */
export async function startInBackground<TResult>(
  ctx: ToolContext,
  options: SpawnOptions<TResult>,
  name: string,
  finish: (result: TResult) => Completion,
  fail: (error: unknown) => Completion,
): Promise<{ subagentId: string } | { error: string }> {
  if (!ctx.inbox) {
    return {
      error:
        "This run has no inbox to deliver a background completion to. Run the agent with wait: true.",
    };
  }
  const parentId = ctx.subagentId ?? ctx.session.id;
  const cap = ctx.subagentConcurrency ?? DEFAULT_SUBAGENT_CONCURRENCY;
  if (
    (ctx.subagentSpawner.liveChildren?.(parentId).filter((c) => !c.blocking)
      .length ?? 0) +
      (startingByParent.get(parentId) ?? 0) >=
    cap
  ) {
    return {
      error: `Concurrent subagent limit reached (${cap}). Do not retry; wait for a completion message.`,
    };
  }
  if (!ctx.subagentSpawner.start) {
    return {
      error:
        "This host cannot run subagents in the background. Run the agent with wait: true.",
    };
  }
  startingByParent.set(parentId, (startingByParent.get(parentId) ?? 0) + 1);
  try {
    const { childId, result } = await ctx.subagentSpawner.start(options);
    const notify = (payload: Completion, stopped = false) =>
      ctx.inbox?.push?.({
        id: `${childId}:completion`,
        origin: "subagent-completed",
        from: { sessionId: childId, name },
        outcome: stopped
          ? "stopped"
          : isChildDeadlineResult(payload)
            ? "stopped-for-time"
            : payload.success
              ? "completed"
              : "failed",
        text: JSON.stringify(clipOutput(payload)),
        createdAt: new Date().toISOString(),
      });
    result.then(
      (value) => notify(finish(value)),
      (error) => notify(fail(error), error instanceof StoppedByParentError),
    );
    return { subagentId: childId };
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error) };
  } finally {
    const left = (startingByParent.get(parentId) ?? 1) - 1;
    if (left) startingByParent.set(parentId, left);
    else startingByParent.delete(parentId);
  }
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
    description: `Run another agent on one task. By default you wait for its result; with wait: false it runs in the background and its completion is delivered to you as a message.

The agent's tools, prompt and limits come from its own configuration; you choose only the task and its input. An agent that stops at its time budget returns what it saved and a message saying so.

Agents you can run:
${agents.map(describeAgent).join("\n")}`,
    inputSchema: z.object({
      agent: z.enum(names).describe("Which agent to run"),
      name: z
        .string()
        .describe(
          "Human-readable label shown on the subagent chip. Use about 3–6 words in sentence case that say what is being tested and where. Omit internal IDs, such as objective IDs; keep them in input if required. Examples: 'Token forgery on /api/me', 'Cross-tenant battery commands', 'Shared document disclosure'.",
        ),
      task: z
        .string()
        .min(1)
        .describe("Detailed description of what the agent should accomplish"),
      ...(inputSchema && { input: inputSchema }),
      wait: z
        .boolean()
        .default(true)
        .describe(
          "false runs it in the background: you get its session id at once and keep working. Its completion will be delivered to you as a message; do not sleep or poll for it. Read its progress with read_session when you need detail, and message it with send_message.",
        ),
      toolCallDescription: z
        .string()
        .describe(
          "Concise, human-readable description shown in the tool call row. Use sentence case and omit internal IDs (e.g. 'Delegate shared document disclosure').",
        ),
    }),
    execute: async (
      {
        agent,
        name,
        task,
        input: requested,
        wait,
      }: {
        agent: string;
        name: string;
        task: string;
        input?: unknown;
        wait: boolean;
      },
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
      let subagentDepth: SubagentDepth | undefined;
      try {
        subagentDepth =
          ctx.subagentDepth && childDepth(ctx.subagentDepth, agent);
        target = resolveAgentSpawn(config, { task, input }).target;
        if (target !== undefined) assertUrlInScope(target, ctx);
      } catch (error) {
        if (
          error instanceof AgentSpawnError ||
          error instanceof SubagentDepthError ||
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

      const parentId = ctx.subagentId ?? ctx.session.id;
      let subagentId = "";
      let output = "";
      const finish = (result: unknown) =>
        isChildDeadlineResult(result)
          ? { success: false, subagentId, ...result }
          : isStoppedResult(result)
            ? { success: false, stopped: true, subagentId, output, ...result }
            : { success: true, agent, subagentId, output, result };
      const fail = (error: unknown) => ({
        success: false,
        agent,
        subagentId,
        output,
        error: error instanceof Error ? error.message : String(error),
      });
      const spawnOptions: SpawnOptions<unknown> = {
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
          // The child's depth, computed once; both the blocking spawn and startInBackground carry it.
          subagentDepth,
        },
        parentBus: ctx.eventBus,
        subagentName: name,
        lifecycleInput: { agent, task, input },
        parentSubagentId: ctx.subagentId,
        parentSessionId: parentId,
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
      };

      if (!wait) {
        const started = await startInBackground(
          ctx,
          spawnOptions,
          name,
          finish,
          fail,
        );
        if ("error" in started)
          return { success: false, agent, error: started.error };
        return {
          success: true,
          status: "running",
          agent,
          subagentId: started.subagentId,
          sessionId: started.subagentId,
          message:
            "Running in the background. Its completion will be delivered to you as a message; do not sleep or poll for it. Read its progress with read_session(sessionId) when you need detail, and message it with send_message.",
        };
      }

      try {
        return finish(await ctx.subagentSpawner.spawn(spawnOptions));
      } catch (error) {
        if (signal?.aborted) throw error;
        if (error instanceof StoppedByParentError)
          return { ...fail(error), stopped: true };
        return fail(error);
      }
    },
  });
}
