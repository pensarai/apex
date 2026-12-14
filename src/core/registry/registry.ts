import type { ToolMetadata } from "../tools/metadata";
import type { AnyAgentConfig } from "./agentConfig";

export type RegistrySource = "apex" | "console";

export interface RegistryEntry {
  name: string;
  source: RegistrySource;
}

export type Registered<T extends { name: string }> = T & RegistryEntry;

export type RegistryKind = "tool" | "skill" | "agent";

export interface Registry<T extends { name: string }> {
  readonly kind: RegistryKind;
  /** Throws on an unknown name. */
  get(name: string): Registered<T>;
  has(name: string): boolean;
  list(): readonly Registered<T>[];
}

/** The static shape every tool entry shares, whichever repo defines it. */
export interface ToolDefinition<TToolset extends string = string>
  extends ToolMetadata<TToolset> {
  name: string;
}

export interface SkillDefinition {
  name: string;
  description: string;
}

export interface AgentRegistries {
  tools: Registry<ToolDefinition>;
  skills: Registry<SkillDefinition>;
  agents: Registry<AnyAgentConfig>;
}

export interface RegistryAdditions {
  tools?: readonly ToolDefinition[];
  skills?: readonly SkillDefinition[];
  agents?: readonly AnyAgentConfig[];
}

function createRegistry<T extends { name: string }>(
  kind: RegistryKind,
  entries: readonly Registered<T>[],
): Registry<T> {
  const byName = new Map<string, Registered<T>>();
  for (const entry of entries) {
    const existing = byName.get(entry.name);
    if (existing) {
      throw new Error(
        `${kind} "${entry.name}" is defined by both ${existing.source} and ${entry.source}`,
      );
    }
    byName.set(entry.name, entry);
  }
  const list = Object.freeze([...byName.values()]);
  return {
    kind,
    get(name) {
      const entry = byName.get(name);
      if (!entry) throw new Error(`Unknown ${kind} "${name}"`);
      return entry;
    },
    has: (name) => byName.has(name),
    list: () => list,
  };
}

function register<T extends { name: string }>(
  entries: readonly T[] | undefined,
  source: RegistrySource,
): Registered<T>[] {
  return (entries ?? []).map((entry) => Object.freeze({ ...entry, source }));
}

function assertReferencesResolve(registries: AgentRegistries): void {
  const problems: string[] = [];
  const check = (
    agent: Registered<AnyAgentConfig>,
    kind: RegistryKind,
    names: readonly string[] | undefined,
    registry: Registry<{ name: string }>,
  ) => {
    for (const name of names ?? []) {
      if (!registry.has(name)) {
        problems.push(
          `agent "${agent.name}" (${agent.source}) references unknown ${kind} "${name}"`,
        );
      }
    }
  };
  for (const agent of registries.agents.list()) {
    check(agent, "tool", agent.tools, registries.tools);
    check(agent, "skill", agent.skills, registries.skills);
    check(agent, "agent", agent.agents, registries.agents);
  }
  if (problems.length > 0) {
    throw new Error(`Unresolved agent references:\n- ${problems.join("\n- ")}`);
  }
}

export const EMPTY_REGISTRIES: AgentRegistries = {
  tools: createRegistry("tool", []),
  skills: createRegistry("skill", []),
  agents: createRegistry("agent", []),
};

/**
 * Returns `base` plus `additions`, tagged with `source`. Throws on any name
 * collision and on any agent reference that does not resolve after the merge.
 */
export function extendRegistries(
  base: AgentRegistries,
  additions: RegistryAdditions,
  source: RegistrySource,
): AgentRegistries {
  const merged: AgentRegistries = {
    tools: createRegistry("tool", [
      ...base.tools.list(),
      ...register(additions.tools, source),
    ]),
    skills: createRegistry("skill", [
      ...base.skills.list(),
      ...register(additions.skills, source),
    ]),
    agents: createRegistry("agent", [
      ...base.agents.list(),
      ...register(additions.agents, source),
    ]),
  };
  assertReferencesResolve(merged);
  return merged;
}
