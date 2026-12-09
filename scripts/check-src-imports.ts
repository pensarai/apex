#!/usr/bin/env bun
/**
 * Fails when a file under src/ imports a path outside src/. Consumers such as
 * pensarai/console package apex by shipping src/ alone, so such an import
 * breaks their build. Rule: AGENTS.md, "Non-negotiables".
 */
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import ts from "typescript";

const SOURCE = /\.(?:[cm]?[jt]sx?)$/;

export function escapingImports(path: string, text: string): string[] {
  const { importedFiles } = ts.preProcessFile(text, true, true);
  const src = resolve("src");
  // Every package ships its own package.json, so src/ may read apex's.
  const manifest = resolve("package.json");
  return importedFiles
    .map((file) => file.fileName)
    .filter((spec) => spec.startsWith(".") || isAbsolute(spec))
    .filter((spec) => {
      const target = resolve(dirname(resolve(path)), spec);
      return (
        target !== manifest && target !== src && !target.startsWith(src + sep)
      );
    });
}

function main(): void {
  const root = resolve(import.meta.dirname, "..");
  process.chdir(root);
  // The working tree, as lint sees it: untracked files in, deleted ones out.
  const ls = spawnSync(
    "git",
    ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "src"],
    { encoding: "utf8" },
  );
  if (ls.status !== 0) throw new Error(`git ls-files failed: ${ls.stderr}`);
  const files = [...new Set(ls.stdout.split("\0"))].filter(
    (path) => SOURCE.test(path) && existsSync(join(root, path)),
  );
  const violations = files.flatMap((path) =>
    escapingImports(path, readFileSync(join(root, path), "utf8")).map(
      (spec) => `${relative(root, path)}: imports "${spec}", outside src/`,
    ),
  );
  if (violations.length > 0) {
    console.error(violations.join("\n"));
    console.error(
      "check-src-imports: code under src/ imports only from src/ and packages.",
    );
    process.exit(1);
  }
  console.log(
    `check-src-imports: OK — ${files.length} files under src/ import only from src/ and packages.`,
  );
}

if (import.meta.main) main();
