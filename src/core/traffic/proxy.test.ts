import { describe, expect, it } from "vitest";
import { parseTrafficFlags } from "./flags";
import { trafficCommandEnv, validateTrafficProxy } from "./proxy";

describe("session traffic configuration", () => {
  it("requires opt-in and keeps credentials out of persisted proxy URLs", () => {
    expect(parseTrafficFlags([])).toBeUndefined();
    expect(() =>
      parseTrafficFlags(["--traffic-proxy", "http://localhost:8080"]),
    ).toThrow("--capture-traffic");
    expect(() =>
      validateTrafficProxy({
        url: "http://user:secret@localhost:8080",
        commands: false,
        browserIgnoreHTTPSErrors: false,
      }),
    ).toThrow("credentials");
  });

  it("does not alter process environment or enable TLS bypass implicitly", () => {
    const before = { ...process.env };
    const config = parseTrafficFlags([
      "--capture-traffic",
      "--traffic-proxy",
      "http://127.0.0.1:8080",
      "--traffic-proxy-commands",
    ]);
    expect(config?.proxy?.browserIgnoreHTTPSErrors).toBe(false);
    expect(trafficCommandEnv(config)).toMatchObject({
      HTTPS_PROXY: "http://127.0.0.1:8080/",
      NO_PROXY: "",
    });
    expect(process.env).toEqual(before);
    expect(trafficCommandEnv({ enabled: true })).toEqual({});
  });
});
