import fs from "node:fs/promises";
import type { AgentMode } from "../harness/types";
import { BUILTIN_SKILLS } from "./builtins";
import { parseSkillMd } from "./parser";
import { scanSkillRoots } from "./scanner";
import type { SkillEntry } from "./types";

/**
 * Central registry for all discovered skills.
 *
 * Provides catalog generation for system prompts and on-demand
 * content loading via `readSkillContent()`.
 */
export class SkillsRegistry {
  private skills = new Map<string, SkillEntry>();
  private installedSkills = new Map<string, SkillEntry>();
  private projectRoot?: string;

  // -- Init ------------------------------------------------------------------

  async load(opts?: { projectRoot?: string }): Promise<void> {
    if (opts?.projectRoot !== undefined) {
      this.projectRoot = opts.projectRoot;
    }
    await this.refresh();
  }

  async refresh(): Promise<void> {
    const newMap = new Map<string, SkillEntry>();

    // 1. Load built-in skills first — they take precedence on slug collision
    for (const builtin of BUILTIN_SKILLS) {
      newMap.set(builtin.slug, {
        slug: builtin.slug,
        source: "builtin",
        filePath: "",
        manifest: builtin.manifest,
        scripts: [],
      });
    }

    // 2. Scan filesystem skills — first-write-wins guard in scanner + here
    const entries = await scanSkillRoots({ projectRoot: this.projectRoot });
    const installed = new Map<string, SkillEntry>();
    for (const entry of entries) {
      if (entry.source === "user") installed.set(entry.slug, entry);
      if (!newMap.has(entry.slug)) {
        newMap.set(entry.slug, entry);
      }
    }

    this.installedSkills = installed;
    this.skills = newMap;
  }

  // -- Query -----------------------------------------------------------------

  list(mode?: AgentMode): SkillEntry[] {
    return Array.from(this.skills.values(), (entry) => this.get(entry.slug, mode) ?? entry)
      .map((entry) =>
        mode === "default-v2" &&
        entry.source === "builtin" &&
        entry.slug === "threat-model"
          ? { ...entry, manifest: adaptiveThreatModelSkill.manifest }
          : entry,
      )
      .sort((a, b) => a.slug.localeCompare(b.slug));
  }

  get(slug: string, mode?: AgentMode): SkillEntry | undefined {
    const entry = this.skills.get(slug);
    if (mode === "default-v2" && entry?.source === "project")
      return this.installedSkills.get(slug) ?? entry;
    return entry;
  }

  // -- Content loading -------------------------------------------------------

  /**
   * Read a skill's full instructions from disk on demand.
   * Used by the `read_skill` tool at runtime.
   */
  async readSkillContent(
    slug: string,
    mode?: AgentMode,
  ): Promise<{ name: string; content: string }> {
    const entry = this.get(slug, mode);
    if (!entry) throw new Error(`Skill "${slug}" not found`);

    if (entry.source === "builtin") {
      const builtin =
        mode === "default-v2" && slug === "threat-model"
          ? adaptiveThreatModelSkill
          : BUILTIN_SKILLS.find((b) => b.slug === slug);
      if (!builtin) throw new Error(`Built-in skill "${slug}" not found`);
      return { name: builtin.manifest.name, content: builtin.instructions };
    }

    const raw = await fs.readFile(entry.filePath, "utf-8");
    const { instructions } = parseSkillMd(raw);
    return { name: entry.manifest.name, content: instructions };
  }

  // -- Catalog for system prompt ---------------------------------------------

  /**
   * Build a compact catalog string suitable for inclusion in the system prompt.
   * Shows name, tags, and description for progressive disclosure.
   */
  buildCatalog(mode?: AgentMode): string {
    // Sorted by slug so the catalog is byte-identical across a run and its
    // continuation: the system prompt it feeds must stay cache-stable.
    const all = this.list(mode)
      .filter((entry) => mode !== "default-v2" || entry.source !== "project")
      .sort((a, b) => a.slug.localeCompare(b.slug));
    if (all.length === 0) return "";

    const lines = ["<available_skills>", ""];
    for (const entry of all) {
      const tags =
        entry.manifest.tags && entry.manifest.tags.length > 0
          ? ` (${entry.manifest.tags.join(", ")})`
          : "";
      lines.push(`- **${entry.slug}**${tags} — ${entry.manifest.description}`);
    }
    lines.push(
      "",
      "To load a skill's full instructions, use the `read_skill` tool with the skill name.",
      "</available_skills>",
    );
    return lines.join("\n");
  }
}
