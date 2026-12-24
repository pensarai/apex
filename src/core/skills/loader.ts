import { parseSkillMd } from "./parser";
import type { BuiltInSkill } from "./types";

// The frontmatter block and the one blank line that may follow it, LF or CRLF.
const FRONTMATTER = /^---\r?\n[\s\S]*?\r?\n---\r?\n(?:\r?\n)?/;

/** Build a built-in skill from SKILL.md text. The body is kept byte-for-byte. */
export function loadBuiltInSkill(slug: string, raw: string): BuiltInSkill {
  const { manifest } = parseSkillMd(raw);
  const frontmatter = FRONTMATTER.exec(raw);
  if (!frontmatter) {
    throw new Error(`Built-in skill "${slug}" SKILL.md has no frontmatter end`);
  }
  return {
    slug,
    manifest,
    instructions: raw.slice(frontmatter[0].length),
  };
}
