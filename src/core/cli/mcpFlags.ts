export interface McpFlags {
  disabled: boolean;
  configPath?: string;
}

export function parseMcpFlags(args: readonly string[]): McpFlags {
  const disabled = args.includes("--no-mcp");
  const index = args.indexOf("--mcp-config");
  if (index === -1) return { disabled };
  const configPath = args[index + 1];
  if (!configPath || configPath.startsWith("-")) {
    throw new Error("--mcp-config requires a file path");
  }
  if (disabled) {
    throw new Error("Use either --mcp-config or --no-mcp, not both");
  }
  return { disabled, configPath };
}
