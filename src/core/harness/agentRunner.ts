import { apexRegistries } from "../registry";
import type { AnyAgentConfig } from "../registry/agentConfig";
import type { Registry } from "../registry/registry";
import { createBuiltinSkillsRegistry } from "../skills";
import { AgentRuntime } from "./agentRuntime";
import {
  type NativeDefinitionOptions,
  nativeAgentDefinition,
} from "./agentSpawn";
import type { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import { createInProcessSubagentSpawner } from "./subagentSpawner";
import type { SpecializedAgentInput } from "./types";

/** @public The runtime options an agent takes, plus what a config needs per run. */
export interface AgentFromConfigOptions
  extends SpecializedAgentInput,
    NativeDefinitionOptions {
  /** Appended to the config's task prompt, as a spawn by name does. */
  task?: string;
  /**
   * Resolves the config's `agents` into spawnable children. Default: Apex's
   * agents. Without a `subagentSpawner`, children run in-process from this
   * same registry.
   */
  agents?: Registry<AnyAgentConfig>;
}

/**
 * Builds the agent a registered config runs as, without starting it.
 * `input` is the config's parsed input.
 * @public
 */
export function createAgentFromConfig<TResult = unknown>(
  config: AnyAgentConfig,
  input: unknown,
  options: AgentFromConfigOptions,
): OffensiveSecurityAgent<TResult> {
  const { task = "", agents, extendRun, ...runtime } = options;
  const registry = agents ?? apexRegistries.agents;
  const definition = nativeAgentDefinition(config, input, task, { extendRun });
  const agent = new AgentRuntime(
    {
      ...definition,
      // A caller's extra tools join the active list.
      activeTools: (opts, state) => [
        ...definition.activeTools(opts, state),
        ...Object.keys(opts.extraTools ?? {}),
      ],
    },
    {
      ...runtime,
      skillsRegistry:
        runtime.skillsRegistry ??
        (config.skills.length > 0 ? createBuiltinSkillsRegistry() : undefined),
      subagentSpawner:
        runtime.subagentSpawner ??
        (registry === apexRegistries.agents
          ? undefined
          : createInProcessSubagentSpawner(undefined, { agents: registry })),
      spawnableAgents: (config.agents ?? []).map((name) => registry.get(name)),
    },
  );
  return agent as unknown as OffensiveSecurityAgent<TResult>;
}
