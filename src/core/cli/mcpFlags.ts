export interface McpFlags {
  disabled: boolean;
  configPath?: string;
}

export function parseMcpFlags(args: readonly string[]): McpFlags {
  const disabled = args.includes("--no-mcp");
  const paths: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--mcp-config") {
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
