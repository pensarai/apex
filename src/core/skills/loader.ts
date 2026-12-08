import { parseSkillMd } from "./parser";
import type { BuiltInSkill } from "./types";

const FRONTMATTER_END = /\n---\n\n/;

/** Build a built-in skill from SKILL.md text. The body is kept byte-for-byte. */
export function loadBuiltInSkill(slug: string, raw: string): BuiltInSkill {
  const { manifest } = parseSkillMd(raw);
  const end = FRONTMATTER_END.exec(raw);
  if (!end) {
    throw new Error(`Built-in skill "${slug}" SKILL.md has no frontmatter end`);
  }
  return {
    slug,
    manifest,
    instructions: raw.slice(end.index + end[0].length),
  };
}
