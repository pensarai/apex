import { describe, expect, it } from "vitest";
import { parseSkillMd } from "./parser";

describe("parseSkillMd", () => {
  it("parses a valid SKILL.md with full manifest", () => {
    const raw = `---
name: SQL Injection
description: Advanced SQL injection testing methodology
version: "1.2.0"
tags:
  - web
  - sqli
triggers:
  - sql
  - injection
inputs:
  - name: target_url
    description: The URL to test
    required: true
outputs:
  - name: findings
    description: Discovered SQL injection points
---

# SQL Injection Methodology

Step 1: Identify input parameters...`;

    const { manifest, instructions } = parseSkillMd(raw);

    expect(manifest.name).toBe("SQL Injection");
    expect(manifest.description).toBe(
      "Advanced SQL injection testing methodology",
    );
    expect(manifest.version).toBe("1.2.0");
    expect(manifest.tags).toEqual(["web", "sqli"]);
    expect(manifest.triggers).toEqual(["sql", "injection"]);
    expect(manifest.inputs).toEqual([
      {
        name: "target_url",
        description: "The URL to test",
        required: true,
      },
    ]);
    expect(manifest.outputs).toEqual([
      {
        name: "findings",
        description: "Discovered SQL injection points",
      },
    ]);
    expect(instructions).toContain("# SQL Injection Methodology");
    expect(instructions).toContain("Step 1: Identify input parameters...");
  });

  it("parses minimal SKILL.md with only required fields", () => {
    const raw = `---
name: Basic Skill
description: A simple skill
---

Do stuff.`;

    const { manifest, instructions } = parseSkillMd(raw);
    expect(manifest.name).toBe("Basic Skill");
    expect(manifest.description).toBe("A simple skill");
    expect(manifest.version).toBeUndefined();
    expect(manifest.tags).toBeUndefined();
    expect(instructions).toBe("Do stuff.");
  });

  it("accepts trailing whitespace on the opening and closing delimiter lines", () => {
    const { manifest, instructions } = parseSkillMd(
      "---  \t\nname: Spaced\ndescription: Delimiters with spaces\n---\t \nBody",
    );
    expect(manifest.name).toBe("Spaced");
    expect(instructions).toBe("Body");
  });

  it("accepts a YAML comment on the opening delimiter line", () => {
    const { manifest, instructions } = parseSkillMd(
      "--- # skill manifest\r\nname: Commented\r\ndescription: Has a comment\r\n---\r\nBody",
    );
    expect(manifest.name).toBe("Commented");
    expect(instructions).toBe("Body");
  });

  it("ends the frontmatter only at a line that is just ---", () => {
    const { manifest, instructions } = parseSkillMd(
      '---\nname: Quoted\ndescription: "Use --- as a separator"\n---\nBody',
    );
    expect(manifest.description).toBe("Use --- as a separator");
    expect(instructions).toBe("Body");
  });

  it("throws when missing opening ---", () => {
    expect(() => parseSkillMd("name: test")).toThrow(
      "missing YAML frontmatter",
    );
  });

  it("throws when missing closing ---", () => {
    expect(() => parseSkillMd("---\nname: test\ndescription: foo\n")).toThrow(
      "missing closing ---",
    );
  });

  it("throws when name is missing", () => {
    expect(() => parseSkillMd("---\ndescription: test\n---\nbody")).toThrow(
      "missing required field: name",
    );
  });

  it("throws when description is missing", () => {
    expect(() => parseSkillMd("---\nname: test\n---\nbody")).toThrow(
      "missing required field: description",
    );
  });

  it("handles empty instructions body", () => {
    const raw = `---
name: Empty
description: No body
---`;

    const { manifest, instructions } = parseSkillMd(raw);
    expect(manifest.name).toBe("Empty");
    expect(instructions).toBe("");
  });

  it("filters non-string values from tags array", () => {
    const raw = `---
name: Test
description: Test skill
tags:
  - web
  - 123
---
body`;

    const { manifest } = parseSkillMd(raw);
    // 123 is parsed as a number by yaml, so it should be filtered
    expect(manifest.tags).toEqual(["web"]);
  });
});
