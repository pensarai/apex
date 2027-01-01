import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const script = fileURLToPath(
  new URL("./should-run-console-typecheck.sh", import.meta.url),
);

function shouldRun(input: string) {
  const result = spawnSync(script, { input, encoding: "utf8" });
  expect(result.error).toBeUndefined();
  expect(result.status).toBe(0);
  return result.stdout.trim();
}

describe("should-run-console-typecheck", () => {
  it("skips test-only changes, including an unterminated final line", () => {
    expect(
      shouldRun(
        "src/core/foo.test.ts\nscripts/bar.test.ts\nview.test.tsx\nexample.spec.ts\nnested/view.spec.tsx",
      ),
    ).toBe("should_run=false");
  });

  it("skips documentation, metadata, and unrelated workflow changes", () => {
    expect(
      shouldRun(
        [
          "docs/a.md",
          "fern/b.yml",
          ".github/workflows/ci.yml",
          "decisions/a.md",
          "container/Dockerfile",
          ".agents/a.txt",
          ".agent-instructions/a.txt",
          ".vscode/settings.json",
          "nested/README.md",
          "LICENSE",
          ".gitignore",
          ".prettierignore",
          ".prettierrc.json",
          "biome.jsonc",
          "knip.json",
          "osv-scanner.toml",
          ".grype.yaml",
          "vitest.config.ts",
        ].join("\n") + "\n",
      ),
    ).toBe("should_run=false");
  });

  it.each([
    "src/core/foo.ts",
    "src/index.ts",
    "src/core/SKILL.md",
    "scripts/README.md",
    "package.json",
    "bun.lock",
    "tsconfig.json",
    "tsconfig.lib.json",
    "scripts/build-lib.ts",
    ".github/workflows/integration-ci.yml",
    "unknown.txt",
  ])("runs for %s", (path) => {
    expect(shouldRun(`${path}\n`)).toBe("should_run=true");
  });

  it("runs when safe and runtime changes are mixed", () => {
    expect(shouldRun("README.md\nsrc/core/foo.ts\n")).toBe("should_run=true");
  });

  it("runs when no changed paths are provided", () => {
    expect(shouldRun("")).toBe("should_run=true");
  });
});
