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
