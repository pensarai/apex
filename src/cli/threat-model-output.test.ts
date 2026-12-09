import { spawn } from "node:child_process";
import { mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const rootCli = join(import.meta.dirname, "../cli.ts");
const threatModel = join(import.meta.dirname, "../core/api/threatModel.ts");
const roots: string[] = [];

afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});

/** Runs `pensar threat-model …args` and returns the output path the workflow got. */
async function threatModelOutputPath(
  args: string[],
): Promise<{ root: string; outputPath: string }> {
  const root = await realpath(await mkdtemp(join(tmpdir(), "apex-tm-out-")));
  roots.push(root);
  const preload = join(root, "preload.ts");
  await writeFile(
    preload,
    `import os from "node:os";
import { mock } from "bun:test";
const fixtureOs = { ...os, homedir: () => ${JSON.stringify(root)} };
for (const name of ["os", "node:os"]) {
  mock.module(name, () => ({ ...fixtureOs, default: fixtureOs }));
}
mock.module(${JSON.stringify(threatModel)}, () => ({
  runThreatModelWorkflow: async ({ outputPath }) => {
    console.log("OUTPUT_PATH=" + JSON.stringify(outputPath));
    process.exit(0);
  },
}));
`,
  );
  const child = spawn(
    "bun",
    ["--no-env-file", "--preload", preload, rootCli, "threat-model", ...args],
    {
      cwd: root,
      env: {
        PATH: process.env.PATH,
        OTEL_SDK_DISABLED: "true",
        ANTHROPIC_API_KEY: "test",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let output = "";
  child.stdout.on("data", (chunk) => {
    output += chunk;
  });
  child.stderr.on("data", (chunk) => {
    output += chunk;
  });
  await new Promise((resolve) => child.once("exit", resolve));
  const printed = output.match(/OUTPUT_PATH=(.*)/)?.[1];
  if (!printed) throw new Error(`no output path:\n${output}`);
  return { root, outputPath: JSON.parse(printed) };
}

describe("pensar threat-model --output", () => {
  it.each([
    ["--output"],
    ["-o"],
  ])("never turns an empty %s into the default threat-model.md", async (option) => {
    const { root, outputPath } = await threatModelOutputPath([option, ""]);
    expect(outputPath).not.toBe(join(root, "threat-model.md"));
    expect(outputPath).toBe(root);
  });

  it("writes to threat-model.md when no output is given", async () => {
    const { root, outputPath } = await threatModelOutputPath([]);
    expect(outputPath).toBe(join(root, "threat-model.md"));
  });
});
