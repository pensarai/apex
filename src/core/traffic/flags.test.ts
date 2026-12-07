import { describe, expect, it } from "vitest";
import { parseTrafficFlags } from "./flags";

describe("session traffic configuration", () => {
  it("requires explicit capture opt-in", () => {
    expect(parseTrafficFlags([])).toBeUndefined();
    expect(parseTrafficFlags(["--capture-traffic"])).toEqual({ enabled: true });
  });

  it.each([
    "--traffic-proxy",
    "--traffic-burp-mcp",
  ])("rejects deferred integration option %s", (flag) => {
    expect(() => parseTrafficFlags([flag, "http://localhost:8080"])).toThrow(
      "Unsupported traffic option",
    );
    expect(() =>
      parseTrafficFlags(["--capture-traffic", flag, "http://localhost:8080"]),
    ).toThrow("Unsupported traffic option");
  });
});
