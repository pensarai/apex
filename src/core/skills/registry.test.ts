import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readSkill } from "../agents/offSecAgent/tools/readSkill";
import type { ToolContext } from "../agents/offSecAgent/tools/types";
import { BUILTIN_SKILLS } from "./builtins";
import { SkillsRegistry } from "./registry";
import type { BuiltInSkill } from "./types";

const TEST_PREFIX = "zzregtest-";

describe("SkillsRegistry", () => {
  let registry: SkillsRegistry;
  let tmpRoot: string;
  let skillsDir: string;

  beforeEach(async () => {
    tmpRoot = await fs.mkdtemp(path.join(os.tmpdir(), "skills-reg-test-"));
    skillsDir = path.join(tmpRoot, ".skills");
    await fs.mkdir(skillsDir, { recursive: true });
    registry = new SkillsRegistry();
  });

  afterEach(async () => {
    await fs.rm(tmpRoot, { recursive: true, force: true });
  });

  async function createDirSkill(
    slug: string,
    name: string,
    desc: string,
    tags?: string[],
  ) {
    const dirPath = path.join(skillsDir, slug);
    await fs.mkdir(dirPath, { recursive: true });
    const tagsYaml = tags
      ? `\ntags:\n${tags.map((t) => `  - ${t}`).join("\n")}`
      : "";
    await fs.writeFile(
      path.join(dirPath, "SKILL.md"),
      `---\nname: ${name}\ndescription: ${desc}${tagsYaml}\n---\n\nInstructions for ${name}.`,
    );
  }

  describe("load and list", () => {
    it("loads skills from disk", async () => {
      await createDirSkill(`${TEST_PREFIX}load-b`, "Load B", "Skill B");

      await registry.load({ projectRoot: tmpRoot });

      const all = registry.list();
      const slugs = all.map((e) => e.slug);
      expect(slugs).toContain(`${TEST_PREFIX}load-b`);
    });

    it("list returns all discovered skills", async () => {
      await createDirSkill(`${TEST_PREFIX}a`, "A", "Skill A");
      await createDirSkill(`${TEST_PREFIX}b`, "B", "Skill B");
      await registry.load({ projectRoot: tmpRoot });

      const all = registry.list();
      const slugs = all.map((e) => e.slug);
      expect(slugs).toContain(`${TEST_PREFIX}a`);
      expect(slugs).toContain(`${TEST_PREFIX}b`);
    });
  });

  describe("buildCatalog", () => {
    it("keeps project skill metadata out of the default-v2 system prompt while allowing explicit reads", async () => {
      const slug = `${TEST_PREFIX}project-only`;
      await createDirSkill(
        slug,
        "Project skill",
        "Checkout-controlled instructions",
      );
      await registry.load({ projectRoot: tmpRoot });

      expect(registry.buildCatalog()).toContain(slug);
      const catalog = registry.buildCatalog("default-v2");
      expect(catalog).not.toContain(slug);
      expect(catalog).not.toContain("Checkout-controlled instructions");
      expect((await registry.readSkillContent(slug)).content).toContain(
        "Instructions for Project skill",
      );
    });

    it("keeps catalog ordering stable across discovery order and refreshes", async () => {
      await createDirSkill(`${TEST_PREFIX}z`, "Z", "Last");
      await createDirSkill(`${TEST_PREFIX}a`, "A", "First");
      await registry.load({ projectRoot: tmpRoot });
      const slugs = registry.list().map((skill) => skill.slug);
      expect(slugs).toEqual([...slugs].sort((a, b) => a.localeCompare(b)));
      const catalog = registry.buildCatalog();
      await registry.refresh();
      expect(registry.buildCatalog()).toBe(catalog);
    });

    it("returns empty string when no skills", async () => {
      const emptyRegistry = new SkillsRegistry();
      expect(emptyRegistry.buildCatalog()).toBe("");
    });

    it("includes skill name, description, and tags in <available_skills> format", async () => {
      await createDirSkill(
        `${TEST_PREFIX}cat`,
        "Catalog Skill",
        "A cataloged skill",
        ["web", "api"],
      );
      await registry.load({ projectRoot: tmpRoot });

      const catalog = registry.buildCatalog();
      expect(catalog).toContain("<available_skills>");
      expect(catalog).toContain("</available_skills>");
      expect(catalog).toContain(`${TEST_PREFIX}cat`);
      expect(catalog).toContain("(web, api)");
      expect(catalog).toContain("A cataloged skill");
      expect(catalog).toContain("read_skill");
    });
  });

  describe("readSkillContent", () => {
    it("excludes built-in workflows from v2 discovery and execution while retaining specialized skills", async () => {
      const slug = `${TEST_PREFIX}protocol`;
      await createDirSkill(slug, "Protocol knowledge", "Protocol reference");
      await registry.load({ projectRoot: tmpRoot });
      const tool = readSkill({
        mode: "default-v2",
        skillsRegistry: registry,
      } as ToolContext);
      for (const name of ["threat-model", "pentest"]) {
        expect(registry.get(name, "default-v2")).toBeUndefined();
        expect(
          registry.list("default-v2").map((entry) => entry.slug),
        ).not.toContain(name);
        expect(registry.buildCatalog("default-v2")).not.toContain(
          `**${name}**`,
        );
        await expect(
          registry.readSkillContent(name, "default-v2"),
        ).rejects.toThrow("not found");
        const result = await tool.execute?.(
          { name, toolCallDescription: "Load skill" },
          { toolCallId: "skill", context: {}, messages: [] },
        );
        expect(result).toMatchObject({ success: false });
      }
      expect(
        await tool.execute?.(
          { name: slug, toolCallDescription: "Read protocol reference" },
          { toolCallId: "protocol", context: {}, messages: [] },
        ),
      ).toEqual({
        success: true,
        name: "Protocol knowledge",
        content: "Instructions for Protocol knowledge.",
      });
      expect(registry.get("prompt-injection", "default-v2")).toBeDefined();
      expect(
        (await registry.readSkillContent("threat-model")).content,
      ).toContain("Work through these eight phases");
    });

    it("reads skill instructions from disk", async () => {
      await createDirSkill(
        `${TEST_PREFIX}read`,
        "Readable",
        "A readable skill",
      );
      await registry.load({ projectRoot: tmpRoot });

      const { name, content } = await registry.readSkillContent(
        `${TEST_PREFIX}read`,
      );
      expect(name).toBe("Readable");
      expect(content).toContain("Instructions for Readable.");
    });

    it("throws for unknown slug", async () => {
      await registry.load({ projectRoot: tmpRoot });
      await expect(registry.readSkillContent("no-such-skill")).rejects.toThrow(
        "not found",
      );
    });
  });

  describe("refresh", () => {
    it("picks up new skills on refresh", async () => {
      await registry.load({ projectRoot: tmpRoot });
      const before = registry.get(`${TEST_PREFIX}refresh`);
      expect(before).toBeUndefined();

      await createDirSkill(`${TEST_PREFIX}refresh`, "Refresh", "New");
      await registry.refresh();

      const after = registry.get(`${TEST_PREFIX}refresh`);
      expect(after).toBeDefined();
    });
  });

  describe("built-in skills", () => {
    const testBuiltin: BuiltInSkill = {
      slug: `${TEST_PREFIX}builtin-test`,
      manifest: {
        name: "Built-in Test Skill",
        description: "A test built-in skill",
        tags: ["test"],
      },
      instructions: "These are the built-in instructions.",
    };

    beforeEach(() => {
      BUILTIN_SKILLS.push(testBuiltin);
    });

    afterEach(() => {
      const idx = BUILTIN_SKILLS.indexOf(testBuiltin);
      if (idx !== -1) BUILTIN_SKILLS.splice(idx, 1);
    });

    it("appears in list() and get()", async () => {
      await registry.load({ projectRoot: tmpRoot });

      const all = registry.list();
      const slugs = all.map((e) => e.slug);
      expect(slugs).toContain(testBuiltin.slug);

      const entry = registry.get(testBuiltin.slug);
      expect(entry).toBeDefined();
      expect(entry?.source).toBe("builtin");
      expect(entry?.manifest.name).toBe("Built-in Test Skill");
      expect(entry?.manifest.description).toBe("A test built-in skill");
    });

    it("readSkillContent returns in-memory content", async () => {
      await registry.load({ projectRoot: tmpRoot });

      const { name, content } = await registry.readSkillContent(
        testBuiltin.slug,
      );
      expect(name).toBe("Built-in Test Skill");
      expect(content).toBe("These are the built-in instructions.");
    });

    it("takes precedence over file-based skill with the same slug", async () => {
      // Create a file-based skill with the same slug as the built-in
      await createDirSkill(
        testBuiltin.slug,
        "File-based Version",
        "This should be shadowed",
      );

      await registry.load({ projectRoot: tmpRoot });

      const entry = registry.get(testBuiltin.slug);
      expect(entry).toBeDefined();
      expect(entry?.source).toBe("builtin");
      expect(entry?.manifest.name).toBe("Built-in Test Skill");

      const { content } = await registry.readSkillContent(testBuiltin.slug);
      expect(content).toBe("These are the built-in instructions.");
    });

    it("appears in buildCatalog()", async () => {
      await registry.load({ projectRoot: tmpRoot });

      const catalog = registry.buildCatalog();
      expect(catalog).toContain(testBuiltin.slug);
      expect(catalog).toContain("A test built-in skill");
      expect(catalog).toContain("(test)");
    });
  });
});
