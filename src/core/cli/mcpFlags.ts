import { resolve } from "node:path";
import { optionValueIndexes } from "./optionValues";

export interface McpFlags {
  disabled: boolean;
  configPath?: string;
}

export function parseMcpFlags(args: readonly string[]): McpFlags {
  let disabled = false;
  const paths: string[] = [];
  const optionValues = optionValueIndexes(args);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (optionValues.has(i)) continue;
    if (arg === "--no-mcp") {
      disabled = true;
    } else if (arg === "--mcp-config") {
      const value = args[i + 1];
      if (!value || value.startsWith("-")) {
        throw new Error("--mcp-config requires a file path");
      }
      paths.push(value);
      i++;
    } else if (arg.startsWith("--mcp-config=")) {
      const value = arg.slice("--mcp-config=".length);
      if (!value) throw new Error("--mcp-config requires a file path");
      paths.push(value);
    }
  }
  if (paths.length === 0) return { disabled };
  if (paths.length > 1) throw new Error("Give --mcp-config only once");
  if (disabled) {
    throw new Error("Use either --mcp-config or --no-mcp, not both");
  }
  return { disabled, configPath: paths[0] };
}

/** `args` without the MCP flags and the --mcp-config value. */
export function withoutMcpFlags(args: readonly string[]): string[] {
  const rest: string[] = [];
  const optionValues = optionValueIndexes(args);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (optionValues.has(i)) {
      rest.push(arg);
    } else if (arg === "--mcp-config") {
      i++;
    } else if (arg !== "--no-mcp" && !arg.startsWith("--mcp-config=")) {
      rest.push(arg);
    }
  }
  return rest;
}

export function hasMcpFlags(args: readonly string[]): boolean {
  return withoutMcpFlags(args).length !== args.length;
}

/** The flags that make a restart read the same MCP config. */
export function mcpLaunchArgs(flags: McpFlags): string[] {
  if (flags.disabled) return ["--no-mcp"];
  return flags.configPath ? ["--mcp-config", resolve(flags.configPath)] : [];
}
