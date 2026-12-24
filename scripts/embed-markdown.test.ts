import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import pkg from "../package.json";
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
      missingSources: [],
    });
  });

  it("reports a generated module whose markdown was deleted", () => {
    const root = mkdtempSync(join(tmpdir(), "embed-markdown-"));
    try {
      const dir = join(root, "src", "skills", "example");
      mkdirSync(dir, { recursive: true });
      writeFileSync(
        join(dir, "SKILL.text.ts"),
        `// Generated from SKILL.md by scripts/embed-markdown.ts. Do not edit; change the .md and rerun it.\nexport default "text";\n`,
      );
      writeFileSync(join(dir, "skill.ts"), `import raw from "./SKILL.text";\n`);
      expect(embedMarkdown(root, { write: false }).missingSources).toEqual([
        "src/skills/example/SKILL.md",
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("treats a CRLF checkout of a fresh module as up to date", () => {
    const repo = resolve(import.meta.dirname, "..");
    const root = mkdtempSync(join(tmpdir(), "embed-markdown-"));
    try {
      symlinkSync(join(repo, "node_modules"), join(root, "node_modules"));
      const dir = join(root, "src", "skills", "example");
      mkdirSync(dir, { recursive: true });
      const md = join(dir, "SKILL.md");
      const generated = join(dir, "SKILL.text.ts");
      writeFileSync(md, "# Example\n\nFirst line.\nSecond line.\n");
      writeFileSync(
        join(dir, "skill.ts"),
        `import raw from "./SKILL.md" with { type: "text" };\n`,
      );
      embedMarkdown(root, { write: true });
      const crlf = (path: string) =>
        writeFileSync(path, readFileSync(path, "utf8").replace(/\n/g, "\r\n"));
      crlf(md);
      crlf(generated);

      expect(embedMarkdown(root, { write: false }).staleModules).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("CLI builds", () => {
  it.each([
    "build",
    "build:binary",
    "build:binaries",
  ] as const)("%s fails on stale embedded markdown before bundling", (script) => {
    expect(pkg.scripts[script]).toMatch(/^bun run embed:markdown:check && /);
  });
});
