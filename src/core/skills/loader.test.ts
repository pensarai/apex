import { describe, expect, it } from "vitest";
import { loadBuiltInSkill } from "./loader";

const FRONTMATTER = "---\nname: Example\ndescription: An example skill\n---\n";
const BODY = "Introduction.\n\n---\n\n# Methodology\n";

describe("loadBuiltInSkill", () => {
  it("drops the blank line after the frontmatter and keeps the body", () => {
    const skill = loadBuiltInSkill("example", `${FRONTMATTER}\n${BODY}`);
    expect(skill.instructions).toBe(BODY);
    expect(skill.manifest.name).toBe("Example");
  });

  it("keeps the introduction when no blank line follows the frontmatter", () => {
    expect(
      loadBuiltInSkill("example", `${FRONTMATTER}${BODY}`).instructions,
    ).toBe(BODY);
  });

  it("reads CRLF line endings", () => {
    const crlf = (text: string) => text.replaceAll("\n", "\r\n");
    expect(
      loadBuiltInSkill("example", crlf(`${FRONTMATTER}\n${BODY}`)).instructions,
    ).toBe(crlf(BODY));
  });

  it("ends the frontmatter only at a line that is just ---", () => {
    const skill = loadBuiltInSkill(
      "example",
      '---\nname: Example\ndescription: "Use --- as a separator"\n---\nBody\n',
    );
    expect(skill.manifest.description).toBe("Use --- as a separator");
    expect(skill.instructions).toBe("Body\n");
  });
});
