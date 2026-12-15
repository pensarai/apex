import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import packageJson from "../../../package.json";

describe("CLI startup", () => {
  it.each([
    [["--version"], `v${packageJson.version}\n`],
    [["--verbose", "version"], `v${packageJson.version}\n`],
    [["-v"], `v${packageJson.version}\n`],
    [["--help"], "Pensar - AI-Powered Penetration Testing CLI"],
  ])("runs %j without loading the AI or telemetry runtime", (args, output) => {
    const cli = new URL("../../cli.ts", import.meta.url);
    const result = spawnSync(
      "bun",
      [
        "--no-env-file",
        "-e",
        `
          process.argv = ["bun", ${JSON.stringify(fileURLToPath(cli))}, ...${JSON.stringify(args)}];
          Bun.plugin({
            name: "unexpected-heavy-imports",
            setup(build) {
              build.onLoad({ filter: /[\\\\/]core[\\\\/](?:ai[\\\\/]index|observability[\\\\/]runtime)\\.ts$/ }, ({ path }) => {
                throw new Error("Unexpected startup import: " + path);
              });
            },
          });
          await import(${JSON.stringify(cli.href)});
        `,
      ],
      {
        cwd: fileURLToPath(new URL("../../../", import.meta.url)),
        encoding: "utf8",
        env: {
          ...process.env,
          OTEL_EXPORTER_OTLP_ENDPOINT: "",
          OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: "",
        },
      },
    );
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain(output);
    expect(result.stderr).toBe("");
  });
});
