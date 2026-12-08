import { apexRegistries } from "../registry";
import type { AnyAgentConfig } from "../registry/agentConfig";
import type { Registry } from "../registry/registry";
import { AgentRuntime } from "./agentRuntime";
import {
  type NativeDefinitionOptions,
  nativeAgentDefinition,
} from "./agentSpawn";
import type { OffensiveSecurityAgent } from "./offensiveSecurityAgent";
import type { SpecializedAgentInput } from "./types";

/** @public The runtime options an agent takes, plus what a config needs per run. */
export interface AgentFromConfigOptions
  extends SpecializedAgentInput,
    NativeDefinitionOptions {
  /** Appended to the config's task prompt, as a spawn by name does. */
  task?: string;
  /** Resolves the config's `agents` into spawnable children. Default: Apex's agents. */
  agents?: Registry<AnyAgentConfig>;
}

/**
 * Builds the agent a registered config runs as, without starting it.
 * `input` is the config's parsed input.
 * @public
 */
export function createAgentFromConfig(
  config: AnyAgentConfig,
  input: unknown,
  options: AgentFromConfigOptions,
): OffensiveSecurityAgent<unknown> {
  const {
    task = "",
    agents = apexRegistries.agents,
    extendRun,
    ...runtime
  } = options;
  const definition = nativeAgentDefinition(config, input, task, { extendRun });
  return new AgentRuntime(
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
      spawnableAgents: (config.agents ?? []).map((name) => agents.get(name)),
    },
  );
}
