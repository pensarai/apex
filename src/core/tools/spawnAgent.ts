import { tool } from "ai";
import { z } from "zod";
import { getModelSettings } from "../ai";
import {
  AgentSpawnError,
  isChildDeadlineResult,
  resolveAgentSpawn,
} from "../harness/agentSpawn";
import { inheritRuntime } from "../harness/inheritRuntime";
import type { AnyAgentConfig } from "../registry/agentConfig";
import { assertUrlInScope, ScopeViolationError } from "./scopeGuard";
import type { ToolContext } from "./types";

function describeAgent(config: AnyAgentConfig): string {
  const input = config.input
    ? ` Input: ${JSON.stringify(z.toJSONSchema(config.input, { io: "input" }))}`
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

  return tool({
    description: `Run another agent on one task and wait for its result.

The agent's tools, prompt and limits come from its own configuration; you choose only the task and its input. An agent that stops at its time budget returns what it saved and a message saying so.

Agents you can run:
${agents.map(describeAgent).join("\n")}`,
    inputSchema: z.object({
      agent: z.enum(names).describe("Which agent to run"),
      task: z
        .string()
        .min(1)
        .describe("Detailed description of what the agent should accomplish"),
      input: z
        .record(z.string(), z.unknown())
        .optional()
        .describe("The agent's input fields, matching its input schema"),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async ({ agent, task, input }, { toolCallId }) => {
      const config = byName.get(agent);
      if (!config) {
        return {
          success: false,
          agent,
          error: `Agent "${agent}" is not one this agent may spawn.`,
        };
      }
      try {
        const resolved = resolveAgentSpawn(config, { task, input });
        if (resolved.target !== undefined)
          assertUrlInScope(resolved.target, ctx);
      } catch (error) {
        if (
          error instanceof AgentSpawnError ||
          error instanceof ScopeViolationError
        ) {
          return { success: false, agent, error: error.message };
        }
        throw error;
      }

      let subagentId = "";
      let output = "";
      try {
        const result = await ctx.subagentSpawner.spawn<unknown>({
          spec: { type: "agent", agent, task, input },
          runtime: {
            findingPolicy: ctx.findingPolicy,
            session: ctx.session,
            ...getModelSettings(ctx),
            abortSignal: ctx.abortSignal,
            sandbox: ctx.sandbox,
            ...inheritRuntime(ctx),
            callbacks: ctx.callbacks,
            credentialManager: ctx.credentialManager,
            environmentVariables: ctx.environmentVariables,
            secretValues: ctx.secretValues,
            display: ctx.display,
            onStepFinish: ctx.onStepFinish,
            onCacheMetrics: ctx.onCacheMetrics,
          },
          parentBus: ctx.eventBus,
          subagentName: agent,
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
        if (ctx.abortSignal?.aborted) throw error;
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
