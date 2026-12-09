export interface McpFlags {
  disabled: boolean;
  configPath?: string;
}

// The CLI's options that take the next argument as their value. That argument
// (a prompt, say) is data, never an MCP flag.
const OPTIONS_WITH_VALUES = new Set([
  "-p",
  "--prompt",
  "-s",
  "--system",
  "--target",
  "--cwd",
  "--mode",
  "--threat-model",
  "--objective",
  "--header",
  "--headers-from",
  "--model",
  "--model-provider",
  "--effort",
  "--log-level",
  "--output",
  "-o",
  "--native-rollout-evidence",
  "--resume",
]);

export function parseMcpFlags(args: readonly string[]): McpFlags {
  let disabled = false;
  const paths: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (OPTIONS_WITH_VALUES.has(arg)) {
      i++;
    } else if (arg === "--no-mcp") {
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
