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
  "edge-mitigations",
  "configuration-hardening",
  "temporary-mitigations",
  "dependency-upgrades",
] as const;

export type ApexSkillName = (typeof APEX_SKILL_NAMES)[number];

/** Create a new SkillsRegistry instance. */
export function createSkillsRegistry(): SkillsRegistry {
  return new SkillsRegistry();
}
