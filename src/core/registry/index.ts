import { APEX_AGENT_NAMES, APEX_AGENTS } from "../agents";
import { BUILTIN_SKILLS } from "../skills/builtins";
import { TOOL_REGISTRY, type ToolFactoryEntry } from "../tools";
import type { ApexToolset } from "../tools/metadata";
import type { ApexToolName } from "./agentConfig";
import {
  type AgentRegistries,
  EMPTY_REGISTRIES,
  extendRegistries,
  type SkillDefinition,
  type ToolDefinition,
} from "./registry";

export { APEX_SKILL_NAMES } from "../skills";
export {
  APEX_TOOLSETS,
  type ApexToolset,
  type ToolEffect,
  type ToolMetadata,
  type ToolNeed,
} from "../tools/metadata";
export {
  type AgentConfig,
  type AgentHooks,
  type AgentLimits,
  type AgentPrompt,
  type AnyAgentConfig,
  type AnyAgentDefinition,
  type ApexAgentName,
  type ApexNames,
  type ApexSkillName,
  type ApexToolName,
  type AssertDisjoint,
  defineAgentConfig,
  isLegacyAgentConfig,
  type LegacyAgentConfig,
  type LegacyAgentSource,
  legacyAgentConfig,
  legacyAgentDefinition,
  type Names,
  type NativeAgentConfig,
  type PromptBuilder,
  type StaticPrompt,
} from "./agentConfig";
export {
  type AgentRegistries,
  EMPTY_REGISTRIES,
  extendRegistries,
  type Registered,
  type Registry,
  type RegistryAdditions,
  type RegistryEntry,
  type RegistryKind,
  type RegistrySource,
  type SkillDefinition,
  type ToolDefinition,
} from "./registry";
export { APEX_AGENT_NAMES, APEX_AGENTS };

export interface ApexToolDefinition extends ToolDefinition<ApexToolset> {
  name: ApexToolName;
  /** The tool's construction entry in the existing tool registry. */
  factoryEntry: ToolFactoryEntry;
}

const APEX_TOOLS: readonly ApexToolDefinition[] = TOOL_REGISTRY.map(
  (entry: ToolFactoryEntry & { name: ApexToolName }) => ({
    name: entry.name,
    effect: entry.effect,
    toolset: entry.toolset,
    ...(entry.sensitive === undefined ? {} : { sensitive: entry.sensitive }),
    ...(entry.needs === undefined ? {} : { needs: entry.needs }),
    factoryEntry: entry,
  }),
);

const APEX_SKILLS: readonly SkillDefinition[] = BUILTIN_SKILLS.map((skill) => ({
  name: skill.slug,
  description: skill.manifest.description,
}));

export const apexRegistries: AgentRegistries = extendRegistries(
  EMPTY_REGISTRIES,
  {
    tools: APEX_TOOLS,
    skills: APEX_SKILLS,
    agents: APEX_AGENT_NAMES.map((name) => APEX_AGENTS[name]),
  },
  "apex",
);
