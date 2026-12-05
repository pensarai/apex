import { describe, expect, it, vi } from "vitest";
import { BUILTIN_SKILLS, type SkillsRegistry } from "../../../skills";
import { buildPentestActiveTools } from "../../specialized/pentest/agent";
import { createToolsForNames } from "./index";
import { readSkill } from "./readSkill";
import type { ToolContext } from "./types";

const options = { toolCallId: "read-skill", messages: [] };
const ctx = { session: { config: {} } } as ToolContext;

describe("runtime skill discovery", () => {
  it.each([
    "orchestrator",
    "worker",
  ] as const)("loads bundled traffic instructions on demand for a headless %s", async (role) => {
    const names = buildPentestActiveTools(role, ctx.session);
    expect(names).toContain("read_skill");
    const tools = createToolsForNames(
      ctx,
      names.filter((name) => name === "read_skill"),
    );
    const tool = tools.read_skill;
    expect(tool).toBeDefined();
    const skill = BUILTIN_SKILLS.find(
      (entry) => entry.slug === "traffic-investigation",
    );
    expect(skill).toBeDefined();
    expect(tool.description).toContain(skill!.slug);
    expect(tool.description).toContain(skill!.manifest.description);
    expect(tool.description).not.toContain(skill!.instructions);
    expect(Buffer.byteLength(tool.description!)).toBeLessThan(1024);
    const result = await tool.execute!(
      {
        name: "traffic-investigation",
        toolCallDescription: "Investigate request evidence",
      },
      options,
    );
    expect(result).toEqual({
      success: true,
      name: skill!.manifest.name,
      content: skill!.instructions,
    });
  });

  it("does not fall back past a host-provided registry", async () => {
    const registry = {
      readSkillContent: vi.fn().mockRejectedValue(new Error("not available")),
      list: () => [{ slug: "host-workflow" }],
    } as unknown as SkillsRegistry;
    const tool = readSkill({ ...ctx, skillsRegistry: registry });
    const result = await tool.execute!(
      { name: "traffic-investigation", toolCallDescription: "Read skill" },
      options,
    );
    expect(result).toMatchObject({ success: false });
    expect(result).not.toHaveProperty("content");
    expect(tool.description).not.toContain("traffic-investigation");
    expect(registry.readSkillContent).toHaveBeenCalledWith(
      "traffic-investigation",
    );
  });

  it("rejects filesystem paths without a host-provided registry", async () => {
    const result = await readSkill(ctx).execute!(
      { name: "/tmp/unregistered/SKILL.md", toolCallDescription: "Read skill" },
      options,
    );
    expect(result).toMatchObject({ success: false });
    expect(result).not.toHaveProperty("content");
  });
});
