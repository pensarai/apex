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
