import type { StreamTextResult, ToolSet } from "ai";
import type { z } from "zod";
import type { ApexAgentName } from "../agents";
import type { AgentDefinition } from "../harness/defineAgent";
import type { LegacySubagentSpec } from "../harness/subagentSpawner";
import type { ApexSkillName } from "../skills";
import type { ToolName } from "../tools";
import type { BrowserEngine } from "../tools/playwrightMcp";

/** The names an agent config may reference. Each host supplies its own unions. */
export interface Names {
  tool: string;
  skill: string;
  agent: string;
  toolset: string;
}

export type ApexToolName = ToolName;
export type { ApexAgentName, ApexSkillName };

export type ApexNames = {
  tool: ApexToolName;
  skill: ApexSkillName;
  agent: ApexAgentName;
  toolset: never;
};

/**
 * Fails `tsc` at the use site when two name unions overlap, naming the
 * overlap: `const ok: AssertDisjoint<ApexToolName, ConsoleToolName> = true;`
 */
export type AssertDisjoint<A extends string, B extends string> = [
  Extract<A, B>,
] extends [never]
  ? true
  : { overlappingNames: Extract<A, B> };

// Methods (not function-typed properties) throughout, so a config typed on
// its own input stays assignable to the registry's `AnyAgentConfig`.

/** A prompt computed from input while builders migrate to static files. */
export interface PromptBuilder<I> {
  build(input: I): { system?: string; task: string };
}

export interface StaticPrompt<I> {
  /** Path to a `.md` file, or the literal system prompt. */
  system: string;
  task?(input: I): string;
}

export type AgentPrompt<I> = StaticPrompt<I> | PromptBuilder<I>;

export interface AgentLimits {
  steps: number;
  /** Wall-clock budget for one run of this agent. */
  timeMinutes?: number;
  onDeadline?: "wrap-up" | "stop";
  subagentConcurrency?: number;
  maxSubagentDepth?: number;
}

/** The code a config cannot express as data. */
export interface AgentHooks<I, O> {
  target?(input: I): string | undefined;
  browserEngine?(input: I): BrowserEngine | undefined;
  cwd?(input: I): string | undefined;
  fileRoot?(input: I): string | undefined;
  /** Returns an error message for the model, or undefined when the answer is acceptable. */
  validateResponse?(input: I, answer: O): string | undefined;
  resolveResult?(
    input: I,
    answer: O | undefined,
    stream: StreamTextResult<ToolSet, never>,
  ): unknown;
}

interface AgentConfigFields<N extends Names, I, O> {
  name: string;
  /** Routing hint shown to parents and pickers. */
  description: string;
  input?: z.ZodType<I>;
  tools: readonly N["tool"][];
  toolsets?: readonly N["toolset"][];
  /** Explicit; there is no "all". */
  skills: readonly N["skill"][];
  /** Children it may spawn; its own name allows a copy. */
  agents?: readonly N["agent"][];
  connectors?: "inherit" | "none";
  output?: z.ZodType<O>;
  approval?: "human" | "none";
  hooks?: AgentHooks<I, O>;
}

export interface NativeAgentConfig<
  N extends Names = ApexNames,
  I = unknown,
  O = unknown,
> extends AgentConfigFields<N, I, O> {
  prompt: AgentPrompt<I>;
  limits: AgentLimits;
  legacy?: never;
}

// biome-ignore lint/suspicious/noExplicitAny: a registry holds definitions of many input types; callers narrow at the use site.
export type AnyAgentDefinition = AgentDefinition<any, any, any>;

export type LegacyAgentSource =
  | { definition: AnyAgentDefinition }
  | { factory: () => AnyAgentDefinition };

/**
 * A builder-style definition registered unchanged. Its builders still decide
 * the prompt, tool roster and stop rules; `tools`, `skills` and `agents` list
 * only what is declared statically.
 */
export interface LegacyAgentConfig<
  N extends Names = ApexNames,
  I = unknown,
  O = unknown,
> extends AgentConfigFields<N, I, O> {
  prompt: PromptBuilder<I>;
  limits?: AgentLimits;
  legacy: LegacyAgentSource;
  /** Today's typed spawn spec for a spawn by name; absent means it runs only as a root. */
  toSpec?(task: string, input: I): LegacySubagentSpec;
}

export type AgentConfig<N extends Names = ApexNames, I = unknown, O = unknown> =
  | NativeAgentConfig<N, I, O>
  | LegacyAgentConfig<N, I, O>;

/** What a registry stores: any config, over any host's names. */
export type AnyAgentConfig = AgentConfig<Names, unknown, unknown>;

export const defineAgentConfig = <
  N extends Names = ApexNames,
  I = unknown,
  O = unknown,
>(
  config: NativeAgentConfig<N, I, O>,
): NativeAgentConfig<N, I, O> => config;

export function isLegacyAgentConfig<N extends Names, I, O>(
  config: AgentConfig<N, I, O>,
): config is LegacyAgentConfig<N, I, O> {
  return config.legacy !== undefined;
}

function resolveLegacySource(source: LegacyAgentSource): AnyAgentDefinition {
  return "definition" in source ? source.definition : source.factory();
}

/** The wrapped definition, built fresh for a factory. */
export function legacyAgentDefinition(
  config: LegacyAgentConfig<Names, unknown, unknown>,
): AnyAgentDefinition {
  return resolveLegacySource(config.legacy);
}

/** Registers a builder-style definition by its own name, behaviour unchanged. */
export function legacyAgentConfig<N extends Names = ApexNames, I = unknown>(
  legacy: LegacyAgentSource,
  meta: {
    description: string;
    tools?: readonly N["tool"][];
    skills?: readonly N["skill"][];
    agents?: readonly N["agent"][];
    limits?: AgentLimits;
    connectors?: "inherit" | "none";
    input?: z.ZodType<I>;
    toSpec?(task: string, input: I): LegacySubagentSpec;
  },
): LegacyAgentConfig<N, I> {
  return {
    name: resolveLegacySource(legacy).name,
    description: meta.description,
    tools: meta.tools ?? [],
    skills: meta.skills ?? [],
    agents: meta.agents ?? [],
    limits: meta.limits,
    ...(meta.connectors ? { connectors: meta.connectors } : {}),
    ...(meta.input ? { input: meta.input } : {}),
    ...(meta.toSpec ? { toSpec: meta.toSpec } : {}),
    legacy,
    prompt: {
      build: (input) => {
        const definition = resolveLegacySource(legacy);
        const state = definition.createState?.(input);
        return {
          system: definition.system?.(input, state),
          task: definition.prompt(input, state),
        };
      },
    },
  };
}
