import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { z } from "zod";
import { connectorToolName, MAX_CONNECTOR_TOOLS } from "../connectors";

/** The only config read without a flag; never a path under the working directory. */
export function defaultMcpConfigPath(): string {
  return join(homedir(), ".pensar", "mcp.json");
}

const SERVER_NAME = /^[A-Za-z0-9-]+$/;

// The SDK negotiates these; a configured one would be sent alongside its own.
const SESSION_HEADERS = new Set(["mcp-session-id", "mcp-protocol-version"]);

const toolsSchema = z
  .record(
    z.string().min(1),
    z.strictObject({
      readOnly: z.boolean({
        error: "set readOnly to true or false for every allowlisted tool",
      }),
    }),
  )
  .refine((tools) => Object.keys(tools).length > 0, {
    message: "allowlist at least one tool",
  });

const stdioServerSchema = z.strictObject({
  command: z.string().min(1),
  args: z.array(z.string()).optional(),
  env: z.record(z.string(), z.string()).optional(),
  cwd: z.string().min(1).optional(),
  tools: toolsSchema,
});

const httpServerSchema = z.strictObject({
  url: z.url({ protocol: /^https?$/ }),
  headers: z.record(z.string(), z.string()).optional(),
  tools: toolsSchema,
});

const configSchema = z.strictObject({
  mcpServers: z.record(z.string(), z.record(z.string(), z.unknown())),
});

export type McpToolPolicy = { readOnly: boolean };

export type McpServerConfig =
  | {
      name: string;
      transport: "stdio";
      command: string;
      args: string[];
      env: Record<string, string>;
      cwd: string;
      tools: Record<string, McpToolPolicy>;
    }
  | {
      name: string;
      transport: "http";
      url: string;
      headers: Record<string, string>;
      tools: Record<string, McpToolPolicy>;
    };

export interface McpConfig {
  path: string;
  servers: McpServerConfig[];
}

/**
 * Reads and validates an MCP config. Without `explicitPath`, a missing
 * default file means no config; an explicit path must exist. Throws on an
 * invalid config, so a mistake fails before the run starts.
 */
export async function loadMcpConfig(
  explicitPath?: string,
): Promise<McpConfig | undefined> {
  const path = explicitPath ? resolve(explicitPath) : defaultMcpConfigPath();
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if (!explicitPath && (error as NodeJS.ErrnoException).code === "ENOENT") {
      return undefined;
    }
    throw new Error(
      `Could not read the MCP config ${path}: ${(error as Error).message}`,
    );
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    // The parser's message can quote the file, credentials included.
    throw new Error(`The MCP config ${path} is not valid JSON.`);
  }
  return parseMcpConfig(raw, path);
}

export function parseMcpConfig(raw: unknown, path: string): McpConfig {
  const invalid = (message: string) =>
    new Error(`Invalid MCP config ${path}:\n${message}`);
  const parsed = configSchema.safeParse(raw);
  if (!parsed.success) throw invalid(z.prettifyError(parsed.error));
  const servers = Object.entries(parsed.data.mcpServers)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, entry]): McpServerConfig => {
      if (!SERVER_NAME.test(name)) {
        throw invalid(
          `server name "${name}" may use only letters, digits and -`,
        );
      }
      const isHttp = "url" in entry;
      if (isHttp === "command" in entry) {
        throw invalid(
          `server "${name}" needs exactly one of "command" (stdio) or "url" (Streamable HTTP)`,
        );
      }
      const result = (isHttp ? httpServerSchema : stdioServerSchema).safeParse(
        entry,
      );
      if (!result.success) {
        throw invalid(`server "${name}": ${z.prettifyError(result.error)}`);
      }
      const server = result.data;
      if ("command" in server) {
        return {
          name,
          transport: "stdio",
          command: server.command,
          args: server.args ?? [],
          env: server.env ?? {},
          // Never the working directory, which may be a target's checkout.
          cwd: resolve(dirname(path), server.cwd ?? "."),
          tools: server.tools,
        };
      }
      const sessionHeader = Object.keys(server.headers ?? {}).find((header) =>
        SESSION_HEADERS.has(header.toLowerCase()),
      );
      if (sessionHeader) {
        throw invalid(
          `server "${name}": remove the "${sessionHeader}" header; the MCP session sets it`,
        );
      }
      return {
        name,
        transport: "http",
        url: server.url,
        headers: server.headers ?? {},
        tools: server.tools,
      };
    });
  assertToolNamesUsable(servers, path);
  return { path, servers };
}

function assertToolNamesUsable(servers: McpServerConfig[], path: string) {
  let total = 0;
  for (const server of servers) {
    const byAlias = new Map<string, string>();
    for (const tool of Object.keys(server.tools)) {
      total++;
      const alias = connectorToolName(mcpConnectorKey(server.name), tool);
      if (!alias) continue;
      const other = byAlias.get(alias);
      if (other) {
        throw new Error(
          `Invalid MCP config ${path}: server "${server.name}" allowlists "${other}" and "${tool}", which map to the same tool name. Remove one.`,
        );
      }
      byAlias.set(alias, tool);
    }
  }
  if (total > MAX_CONNECTOR_TOOLS) {
    throw new Error(
      `Invalid MCP config ${path}: it allowlists ${total} tools, more than the ${MAX_CONNECTOR_TOOLS} one run can take.`,
    );
  }
}

export function mcpConnectorKey(serverName: string): string {
  return `mcp:${serverName}`;
}
