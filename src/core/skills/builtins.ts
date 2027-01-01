import { configurationHardeningSkill } from "./configuration-hardening/skill";
import { dependencyUpgradesSkill } from "./dependency-upgrades/skill";
import { edgeMitigationsSkill } from "./edge-mitigations/skill";
import { pentestSkill } from "./pentest/skill";
import { promptInjectionSkill } from "./prompt-injection/skill";
import { temporaryMitigationsSkill } from "./temporary-mitigations/skill";
import { threatModelSkill } from "./threat-model/skill";
import type { BuiltInSkill } from "./types";

export { buildPentestPrompt } from "./pentest/skill";
export { promptInjectionSkill } from "./prompt-injection/skill";
export { buildThreatModelPrompt } from "./threat-model/skill";

/**
 * Skills bundled with the application, one folder per skill.
 *
 * Built-in skills are loaded into the SkillsRegistry before filesystem skills,
 * so they take precedence on slug collision (first-write-wins).
 *
 * To add one, create `<slug>/SKILL.md`, load it in `<slug>/skill.ts`, and add
 * it here and to APEX_SKILL_NAMES.
 */
export const BUILTIN_SKILLS: BuiltInSkill[] = [
  pentestSkill,
  threatModelSkill,
  promptInjectionSkill,
  edgeMitigationsSkill,
  configurationHardeningSkill,
  temporaryMitigationsSkill,
  dependencyUpgradesSkill,
];
