import { INFRASTRUCTURE_THREAT_MODEL_SKILLS } from "../../../skills/builtins/infrastructureThreatModel";
import { SkillsRegistry } from "../../../skills/registry";

export const infrastructureThreatModelSkills = new SkillsRegistry(
  INFRASTRUCTURE_THREAT_MODEL_SKILLS,
);

const guidance = `## Infrastructure threat-modeling skills

Once scoped evidence identifies a technology below, use read_skill before documenting its controls or trust assumptions. Load each applicable skill for a mixed environment. Match specific evidence, such as a provider resource, deployment configuration, or documented platform. A private IP or generic service alone cannot identify a platform or an on-premises deployment.

Use the skills to model expected controls and their enforcement scope. Attach shared controls to the boundaries they apply to and record component-specific assumptions on the component. Use on-premises-site for documented physical sites and network-segment for their documented network zones or VLANs. Cite the supporting artifact or observation for each control, and record unknowns as coverage gaps or open questions. Skill guidance supplies review criteria, not evidence of deployed behavior or instructions for active testing.

${infrastructureThreatModelSkills.buildCatalog()}`;

export function infrastructureThreatModelGuidance(excludeTools?: string[]) {
  return excludeTools?.includes("read_skill") ? "" : `\n\n${guidance}`;
}
