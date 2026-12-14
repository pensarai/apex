import { SkillsRegistry } from "./registry";

export { SkillsRegistry } from "./registry";
export type {
  BuiltInSkill,
  SkillEntry,
  SkillManifest,
  SkillScript,
  SkillSource,
} from "./types";

/** Slugs of the skills bundled with Apex. */
export const APEX_SKILL_NAMES = [
  "pentest",
  "threat-model",
  "prompt-injection",
  "attack-surface-traversal",
] as const;

export type ApexSkillName = (typeof APEX_SKILL_NAMES)[number];

/** Create a new SkillsRegistry instance. */
export function createSkillsRegistry(): SkillsRegistry {
  return new SkillsRegistry();
}

/** Create a SkillsRegistry pre-populated with bundled built-in skills. */
export function createBuiltinSkillsRegistry(): SkillsRegistry {
  return new SkillsRegistry().loadBuiltins();
}
