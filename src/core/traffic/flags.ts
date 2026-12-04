import { resolve } from "node:path";
import { validateTrafficProxy } from "./proxy";
import { type TrafficConfig, TrafficConfigSchema } from "./types";

export function parseTrafficFlags(
  args: readonly string[],
): TrafficConfig | undefined {
  if (!args.includes("--capture-traffic")) {
    if (args.some((arg) => arg.startsWith("--traffic-")))
      throw new Error("Traffic options require --capture-traffic");
    return undefined;
  }
  const value = (flag: string) => {
    const index = args.indexOf(flag);
    if (index < 0) return undefined;
    const next = args[index + 1];
    if (!next || next.startsWith("--"))
      throw new Error(`${flag} requires a value`);
    return next;
  };
  const proxy = value("--traffic-proxy");
  const ca = value("--traffic-ca");
  if (
    !proxy &&
    (ca ||
      args.includes("--traffic-proxy-commands") ||
      args.includes("--traffic-browser-insecure"))
  )
    throw new Error("Proxy options require --traffic-proxy");
  const mcpUrl = value("--traffic-burp-mcp");
  const config = TrafficConfigSchema.parse({
    ...(mcpUrl
      ? {
          burp: {
            mcpUrl,
            dedicatedProject: args.includes("--traffic-burp-dedicated"),
          },
        }
      : {}),
    enabled: true,
    ...(proxy
      ? {
          proxy: {
            url: proxy,
            caFile: ca ? resolve(ca) : undefined,
            commands: args.includes("--traffic-proxy-commands"),
            browserIgnoreHTTPSErrors: args.includes(
              "--traffic-browser-insecure",
            ),
          },
        }
      : {}),
  });
  if (config.proxy) validateTrafficProxy(config.proxy);
  return config;
}
