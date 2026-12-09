import { describe, expect, it } from "vitest";
import { resolveCliLogLevel } from "./logLevelArgs";
import { hasMcpFlags, parseMcpFlags, withoutMcpFlags } from "./mcpFlags";
import { stripObfuscateFlags } from "./obfuscateArgs";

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

  it("keeps --no-mcp after a prompt that looks like a global flag", () => {
    for (const prompt of ["--quiet", "--verbose", "--obfuscate"]) {
      const argv = ["-p", prompt, "--no-mcp"];
      stripObfuscateFlags(argv);
      resolveCliLogLevel(argv);
      expect(argv, prompt).toEqual(["-p", prompt, "--no-mcp"]);
      expect(parseMcpFlags(argv), prompt).toEqual({ disabled: true });
    }
  });
});

describe("withoutMcpFlags", () => {
  it("drops the MCP flags and the config path only", () => {
    expect(
      withoutMcpFlags([
        "--mcp-config",
        "a.json",
        "--resume",
        "ses_1",
        "--no-mcp",
      ]),
    ).toEqual(["--resume", "ses_1"]);
    expect(
      withoutMcpFlags(["--mcp-config=a.json", "--resume", "ses_1"]),
    ).toEqual(["--resume", "ses_1"]);
  });

  it("keeps an option value that looks like an MCP flag", () => {
    const args = ["-p", "--no-mcp", "--target", "--mcp-config=x.json"];
    expect(withoutMcpFlags(args)).toEqual(args);
    expect(hasMcpFlags(args)).toBe(false);
  });
});
