import type { TrafficConfig } from "./types";

export function parseTrafficFlags(
  args: readonly string[],
): TrafficConfig | undefined {
  const unsupported = args.find((arg) => arg.startsWith("--traffic-"));
  if (unsupported)
    throw new Error(
      `Unsupported traffic option: ${unsupported}. Use --capture-traffic for local capture.`,
    );
  return args.includes("--capture-traffic") ? { enabled: true } : undefined;
}
