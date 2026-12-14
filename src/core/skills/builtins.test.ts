import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { BUILTIN_SKILLS } from "./builtins";
import fixture from "./builtins.fixture.json";
import { APEX_SKILL_NAMES } from "./index";

describe("built-in skills", () => {
  it("APEX_SKILL_NAMES matches the registered built-in slugs", () => {
    expect([...APEX_SKILL_NAMES]).toEqual(BUILTIN_SKILLS.map((s) => s.slug));
  });

  it("covers every fixture entry", () => {
    expect(Object.keys(fixture).sort()).toEqual(
      BUILTIN_SKILLS.map((s) => s.slug).sort(),
    );
  });

  describe.each(BUILTIN_SKILLS)("$slug", (skill) => {
    const expected = fixture[skill.slug as keyof typeof fixture];

    it("keeps the manifest", () => {
      expect(skill.manifest).toEqual(expected.manifest);
    });

    it("keeps the instructions byte-identical", () => {
      expect(skill.instructions.length).toBe(expected.length);
      expect(
        createHash("sha256").update(skill.instructions).digest("hex"),
      ).toBe(expected.sha256);
    });
  });
});
