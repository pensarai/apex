import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const rootCli = join(import.meta.dirname, "../cli.ts");
const modulePath = (name: string) =>
  JSON.stringify(join(import.meta.dirname, name));

async function run(flags: string[]) {
  const root = await mkdtemp(join(tmpdir(), "apex-targeted-traffic-"));
  try {
    const preload = join(root, "preload.ts");
    await writeFile(
      preload,
      `
      import os from "node:os";
      import { mock } from "bun:test";
      const fixtureOs = { ...os, homedir: () => ${JSON.stringify(root)} };
      for (const name of ["os", "node:os"]) mock.module(name, () => ({ ...fixtureOs, default: fixtureOs }));
      mock.module(${modulePath("../core/config/index.ts")}, () => ({ config: { get: async () => ({}) } }));
      mock.module(${modulePath("../core/session/index.ts")}, () => ({ sessions: { create: async (input) => {
        console.log("SESSION:" + JSON.stringify(input));
        return { ...input, id: "fixture", rootPath: ${JSON.stringify(root)} };
      } } }));
      mock.module(${modulePath("../core/api/targetedPentest.ts")}, () => ({ runTargetedPentestAgent: async () => ({ findings: [], findingsPath: "findings", pocsPath: "pocs" }) }));
      mock.module(${modulePath("../core/integrations/wandb/upload.ts")}, () => ({ attachWandbToEventBus: async () => null }));
    `,
    );
    return spawnSync(
      "bun",
      [
        "--no-env-file",
        "--preload",
        preload,
        rootCli,
        "targeted-pentest",
        "--target",
        "https://example.test",
        "--objective",
        "Inspect fixture",
        "--model",
        "gpt-4o",
        ...flags,
      ],
      {
        cwd: root,
        encoding: "utf8",
        env: { PATH: process.env.PATH, OTEL_SDK_DISABLED: "true" },
        timeout: 15_000,
      },
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

describe("targeted pentest traffic CLI", () => {
  it.each([
    ["--capture-traffic"],
    [
      "--capture-traffic",
      "--traffic-burp-mcp",
      "http://127.0.0.1:9876/mcp",
      "--traffic-burp-dedicated",
    ],
  ])("enables capture without unrelated header, evidence or reasoning flags: %j", async (...flags) => {
    const result = await run(flags);
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
    const input = JSON.parse(
      result.stdout
        .split("\n")
        .find((line) => line.startsWith("SESSION:"))!
        .slice(8),
    );
    expect(input.config.traffic.enabled).toBe(true);
    expect(input.config.modelReasoning).toBeUndefined();
    expect(input.config.headers).toBeUndefined();
    expect(input.config.nativeRolloutEvidence).toBeUndefined();
    if (flags.includes("--traffic-burp-mcp"))
      expect(input.config.traffic.burp).toMatchObject({
        mcpUrl: "http://127.0.0.1:9876/mcp",
        dedicatedProject: true,
      });
  });

  it("validates traffic flags even when no other session settings are present", async () => {
    const result = await run([
      "--traffic-burp-mcp",
      "http://127.0.0.1:9876/mcp",
    ]);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("require --capture-traffic");
    expect(result.stdout).not.toContain("SESSION:");
  });
});
