import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { parseMcpFlags } from "./mcpFlags";

describe("parseMcpFlags", () => {
  it("reads --mcp-config and --no-mcp", () => {
    expect(parseMcpFlags(["pentest"])).toEqual({ disabled: false });
    expect(parseMcpFlags(["pentest", "--no-mcp"])).toEqual({ disabled: true });
    expect(parseMcpFlags(["pentest", "--mcp-config", "a.json"])).toEqual({
      disabled: false,
      configPath: "a.json",
    });
  });

  it("reads the --mcp-config=<file> spelling", () => {
    expect(parseMcpFlags(["-p", "x", "--mcp-config=client-b.json"])).toEqual({
      disabled: false,
      configPath: "client-b.json",
    });
    expect(() => parseMcpFlags(["--mcp-config="])).toThrow(/file path/);
    expect(() =>
      parseMcpFlags(["--mcp-config=a.json", "--mcp-config", "b.json"]),
    ).toThrow(/only once/);
  });

  it("refuses a missing path and both flags together", () => {
    expect(() => parseMcpFlags(["--mcp-config"])).toThrow(/file path/);
    expect(() => parseMcpFlags(["--mcp-config", "--no-mcp"])).toThrow(
      /file path/,
    );
    expect(() => parseMcpFlags(["--mcp-config", "a.json", "--no-mcp"])).toThrow(
      /not both/,
    );
  });
});

describe("parseMcpFlags and option values", () => {
  it("never reads a prompt or other option value as an MCP flag", () => {
    expect(
      parseMcpFlags(["-p", "--mcp-config=/tmp/other.json", "--no-mcp"]),
    ).toEqual({ disabled: true });
    expect(parseMcpFlags(["-p", "--mcp-config", "x.json"])).toEqual({
      disabled: false,
    });
    expect(parseMcpFlags(["--prompt", "--no-mcp"])).toEqual({
      disabled: false,
    });
  });

  it("skips the value of every option the CLI reads one for", () => {
    const source = readFileSync(
      fileURLToPath(new URL("../../cli.ts", import.meta.url)),
      "utf8",
    );
    const options = [
      ...source.matchAll(/\bget(?:Arg|ArgRequired|AllArgs)\("([^"]+)"/g),
    ].map((match) => match[1]!);
    expect(options).toEqual(expect.arrayContaining(["-p", "--objective"]));
    for (const option of new Set(options)) {
      expect(
        parseMcpFlags([option, "--mcp-config=other.json"]),
        option,
      ).toEqual({ disabled: false });
    }
  });
});
