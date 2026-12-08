import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { embedMarkdown, rewriteTextImports } from "./embed-markdown";

describe("rewriteTextImports", () => {
  it("rewrites single- and multi-line markdown text imports", () => {
    const source = [
      `import raw from "./SKILL.md" with { type: "text" };`,
      `import SECTION from "./prompts/section-a.md" with {`,
      `  type: "text",`,
      `};`,
      `import other from "./other";`,
    ].join("\n");

    const { code, specifiers } = rewriteTextImports(source);

    expect(code).toBe(
      [
        `import raw from "./SKILL.text";`,
        `import SECTION from "./prompts/section-a.text";`,
        `import other from "./other";`,
      ].join("\n"),
    );
    expect(specifiers).toEqual(["./SKILL.md", "./prompts/section-a.md"]);
  });
});

describe("embedded markdown modules", () => {
  it("match their markdown sources, with no text imports left", () => {
    const result = embedMarkdown(resolve(import.meta.dirname, ".."), {
      write: false,
    });
    expect(result).toEqual({
      rewrittenImports: [],
      staleModules: [],
      remainingTextImports: [],
    });
  });
});
