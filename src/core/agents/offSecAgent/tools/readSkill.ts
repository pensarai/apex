import { tool } from "ai";
import { z } from "zod";
import { BUILTIN_SKILLS } from "../../../skills";
import type { ToolContext } from "./types";

export function readSkill(ctx: ToolContext) {
  return tool({
    description:
      "Load a skill's full instructions by name from the available skills catalog." +
      (ctx.skillsRegistry
        ? ""
        : ` Built-in skills: ${BUILTIN_SKILLS.map((skill) => `${skill.slug}: ${skill.manifest.description}`).join("; ")}`),
    inputSchema: z.object({
      name: z.string().describe("Skill slug from the available skills catalog"),
      toolCallDescription: z
        .string()
        .describe(
          "A concise, human-readable description of what this tool call is doing",
        ),
    }),
    execute: async ({ name }) => {
      if (!ctx.skillsRegistry) {
        const builtin = BUILTIN_SKILLS.find((skill) => skill.slug === name);
        return builtin
          ? {
              success: true,
              name: builtin.manifest.name,
              content: builtin.instructions,
            }
          : {
              success: false,
              error: `Unknown built-in skill "${name}". Available: ${BUILTIN_SKILLS.map((skill) => skill.slug).join(", ")}`,
            };
      }

      try {
        const { name: skillName, content } =
          await ctx.skillsRegistry.readSkillContent(name);
        return { success: true, name: skillName, content };
      } catch {
        const available = ctx.skillsRegistry
          .list()
          .map((e) => e.slug)
          .join(", ");
        return {
          success: false,
          error: `Unknown skill "${name}". Available: ${available}`,
        };
      }
    },
  });
}
