#!/usr/bin/env bun
/**
 * Embeds markdown imported as text into generated `<name>.text.ts` modules, so
 * any bundler (esbuild, Vite, Bun) can load it without import attributes.
 *
 *   bun scripts/embed-markdown.ts          rewrite imports, regenerate modules
 *   bun scripts/embed-markdown.ts --check  fail if anything is stale
 */
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";

const ROOTS = ["src"];
const SKIP_DIRS = new Set(["node_modules", ".git", "build", "dist"]);
const SOURCE_FILE = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/;
const GENERATED_SUFFIX = ".text.ts";
const MD_TEXT_IMPORT =
  /import\s+([A-Za-z_$][\w$]*)\s+from\s+(["'])(\.{1,2}\/[^"'\n]+?)\.md\2\s+with\s*\{\s*type\s*:\s*(["'])text\4\s*,?\s*\}\s*;?/g;
const ANY_TEXT_IMPORT = /\bwith\s*\{\s*type\s*:\s*["']text["']\s*,?\s*\}/;
const GENERATED_IMPORT = /from\s+["'](\.{1,2}\/[^"'\n]+?)\.text["']/g;

export function rewriteTextImports(source: string): {
  code: string;
  specifiers: string[];
} {
  const specifiers: string[] = [];
  const code = source.replace(MD_TEXT_IMPORT, (_m, name, _q, spec) => {
    specifiers.push(`${spec}.md`);
    return `import ${name} from "${spec}.text";`;
  });
  return { code, specifiers };
}

function walk(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(join(dir, entry.name), out);
    } else if (entry.isFile()) {
      out.push(join(dir, entry.name));
    }
  }
  return out;
}

function generatedPathFor(mdPath: string): string {
  return join(dirname(mdPath), `${basename(mdPath, ".md")}${GENERATED_SUFFIX}`);
}

function formatWithBiome(root: string, path: string, code: string): string {
  const biome = join(root, "node_modules", ".bin", "biome");
  if (!existsSync(biome)) {
    throw new Error(`embed-markdown: biome not found at ${biome}`);
  }
  const result = spawnSync(biome, ["format", `--stdin-file-path=${path}`], {
    cwd: root,
    input: code,
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(
      `embed-markdown: biome failed on ${path}: ${result.stderr || result.error}`,
    );
  }
  return result.stdout;
}

/** A checkout with `core.autocrlf` turns LF into CRLF; generated modules always embed LF. */
function readLf(path: string): string {
  return readFileSync(path, "utf8").replace(/\r\n/g, "\n");
}

function renderModule(root: string, mdPath: string): string {
  const content = readLf(mdPath);
  const raw = `// Generated from ${basename(mdPath)} by scripts/embed-markdown.ts. Do not edit; change the .md and rerun it.\nexport default ${JSON.stringify(content)};\n`;
  return formatWithBiome(root, relative(root, generatedPathFor(mdPath)), raw);
}

export interface EmbedResult {
  rewrittenImports: string[];
  staleModules: string[];
  remainingTextImports: string[];
  /** Markdown a generated module or a `.text` import names but that no longer exists. */
  missingSources: string[];
}

export function embedMarkdown(
  root: string,
  { write }: { write: boolean },
): EmbedResult {
  const files = ROOTS.flatMap((r) => walk(join(root, r)));
  const mdFiles = new Set<string>();
  const rewrittenImports: string[] = [];
  const remainingTextImports: string[] = [];
  const missingSources = new Set<string>();
  const addSource = (md: string) => {
    if (existsSync(md)) mdFiles.add(md);
    else missingSources.add(relative(root, md));
  };

  for (const file of files) {
    if (file.endsWith(".md")) continue;
    if (file.endsWith(GENERATED_SUFFIX)) {
      addSource(join(dirname(file), `${basename(file, GENERATED_SUFFIX)}.md`));
      continue;
    }
    if (!SOURCE_FILE.test(file)) continue;

    const source = readFileSync(file, "utf8");
    const { code, specifiers } = rewriteTextImports(source);
    for (const spec of specifiers) {
      const md = resolve(dirname(file), spec);
      if (!existsSync(md)) {
        throw new Error(
          `embed-markdown: ${relative(root, file)} imports missing ${spec}`,
        );
      }
      mdFiles.add(md);
    }
    for (const match of code.matchAll(GENERATED_IMPORT)) {
      addSource(resolve(dirname(file), `${match[1]}.md`));
    }
    if (code !== source) {
      rewrittenImports.push(relative(root, file));
      if (write) writeFileSync(file, code);
    }
    if (ANY_TEXT_IMPORT.test(code)) {
      remainingTextImports.push(relative(root, file));
    }
  }

  const staleModules: string[] = [];
  for (const md of [...mdFiles].sort()) {
    const target = generatedPathFor(md);
    const expected = renderModule(root, md);
    const current = existsSync(target) ? readLf(target) : null;
    if (current === expected) continue;
    staleModules.push(relative(root, target));
    if (write) writeFileSync(target, expected);
  }

  return {
    rewrittenImports,
    staleModules,
    remainingTextImports,
    missingSources: [...missingSources].sort(),
  };
}

function main(): void {
  const check = process.argv.includes("--check");
  const root = resolve(import.meta.dirname, "..");
  const result = embedMarkdown(root, { write: !check });
  if (result.missingSources.length > 0) {
    console.error(
      `generated modules whose markdown is missing:\n${result.missingSources.join("\n")}`,
    );
    process.exit(1);
  }

  if (check) {
    const problems = [
      ...result.rewrittenImports.map((f) => `text import to convert: ${f}`),
      ...result.staleModules.map((f) => `stale generated module: ${f}`),
      ...result.remainingTextImports.map(
        (f) => `unsupported text import: ${f}`,
      ),
    ];
    if (problems.length > 0) {
      console.error(problems.join("\n"));
      console.error("Run `bun run embed:markdown` to fix.");
      process.exit(1);
    }
    console.log("embed-markdown: up to date");
    return;
  }

  for (const f of result.rewrittenImports) console.log(`rewrote ${f}`);
  for (const f of result.staleModules) console.log(`wrote ${f}`);
  if (result.remainingTextImports.length > 0) {
    console.error(
      `unsupported text imports remain:\n${result.remainingTextImports.join("\n")}`,
    );
    process.exit(1);
  }
}

if (import.meta.main) main();
