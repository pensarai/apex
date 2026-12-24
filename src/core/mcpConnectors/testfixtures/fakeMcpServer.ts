// A fake MCP server for the provider tests. Runs over stdio when started as a
// script, or behind a Streamable HTTP endpoint through `createFakeMcpServer`.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

const objectSchema = { type: "object", properties: {} } as const;

const TOOLS = [
  {
    name: "echo",
    description: "Echoes its text",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string" } },
      required: ["text"],
    },
    annotations: { readOnlyHint: true },
  },
  {
    name: "files.read",
    description: "Reads a file",
    inputSchema: objectSchema,
  },
  {
    name: "write_note",
    description: "Writes a note",
    inputSchema: objectSchema,
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  { name: "structured", description: "Structured", inputSchema: objectSchema },
  { name: "fail", description: "Always fails", inputSchema: objectSchema },
  { name: "slow", description: "Never answers", inputSchema: objectSchema },
  { name: "env", description: "Lists env names", inputSchema: objectSchema },
  { name: "throws", description: "Protocol error", inputSchema: objectSchema },
  {
    name: "audience",
    description: "Has a user note",
    inputSchema: objectSchema,
  },
  { name: "pid", description: "Its process id", inputSchema: objectSchema },
  { name: "quit", description: "Exits the server", inputSchema: objectSchema },
  { name: "not_allowlisted", description: "Hidden", inputSchema: objectSchema },
];

const TYPED = {
  name: "typed",
  description: "Has an output schema it breaks",
  inputSchema: objectSchema,
  outputSchema: {
    type: "object",
    properties: { count: { type: "number" } },
    required: ["count"],
  },
};

/** `paged` lists `typed` alone on a first page, then the rest. */
export function createFakeMcpServer({ paged = false } = {}): Server {
  const server = new Server(
    { name: "fake", version: "1.0.0" },
    { capabilities: { tools: {} } },
  );
  server.setRequestHandler(ListToolsRequestSchema, async (request) => {
    if (!paged) return { tools: [...TOOLS, TYPED] };
    return request.params?.cursor
      ? { tools: TOOLS }
      : { tools: [TYPED], nextCursor: "2" };
  });
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const args = request.params.arguments ?? {};
    switch (request.params.name) {
      case "echo":
        return { content: [{ type: "text", text: String(args.text) }] };
      case "files.read":
        return { content: [{ type: "text", text: "file body" }] };
      case "write_note":
        return { content: [{ type: "text", text: "written" }] };
      case "structured":
        return {
          content: [{ type: "text", text: "{}" }],
          structuredContent: (args.mirror as Record<string, unknown>) ?? {
            count: 2,
          },
        };
      case "fail":
        return { content: [{ type: "text", text: "denied" }], isError: true };
      case "slow":
        return new Promise(() => {});
      case "env":
        return {
          content: [
            { type: "text", text: Object.keys(process.env).sort().join(",") },
          ],
        };
      case "typed":
        return {
          content: [{ type: "text", text: "{}" }],
          structuredContent: { count: "not a number" },
        };
      case "throws":
        throw new Error(`remote diagnostic ${"x".repeat(40_000)}`);
      case "audience": {
        const userNote = {
          type: "text",
          text: "user-only note",
          annotations: { audience: ["user"] },
        };
        const forModel = { type: "text", text: "for the model" };
        return {
          content: args.mixed
            ? [
                forModel,
                { type: "image", data: "", mimeType: "image/png" },
                userNote,
              ]
            : [forModel, userNote],
        };
      }
      case "pid":
        return { content: [{ type: "text", text: String(process.pid) }] };
      case "quit":
        setTimeout(() => process.exit(0), 10);
        return { content: [{ type: "text", text: "bye" }] };
      default:
        throw new Error(`unknown tool ${request.params.name}`);
    }
  });
  return server;
}

async function main() {
  let mode = process.argv[2] ?? "ok";
  if (mode === "once" || mode === "once-noisy") {
    // Serves on its first start; every later start hangs, or with
    // "once-noisy" fails to initialize.
    const { existsSync, writeFileSync } = await import("node:fs");
    const marker = process.argv[3]!;
    const later = mode === "once" ? "hang" : "noisy";
    mode = existsSync(marker) ? later : "ok";
    writeFileSync(marker, "");
  }
  if (mode === "noisy") {
    // Answers initialize with a long protocol error quoting DOCS_TOKEN.
    const { createInterface } = await import("node:readline");
    for await (const line of createInterface({ input: process.stdin })) {
      const message = JSON.parse(line);
      if (message.method !== "initialize") continue;
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: message.id,
          error: {
            code: -32603,
            message: `init diagnostic ${process.env.DOCS_TOKEN ?? ""} ${"y".repeat(40_000)}`,
          },
        })}\n`,
      );
    }
    return;
  }
  if (mode === "crash") {
    process.stderr.write("fake server failed to start\n");
    process.exit(1);
  }
  if (mode === "leak") {
    process.stderr.write(`bad token ${process.env.DOCS_TOKEN}\n`);
    process.exit(1);
  }
  if (mode === "leak-split") {
    // Writes "bad token <first><rest>" in two reads after `padding` bytes.
    const [, , , first, rest, padding] = process.argv;
    process.stderr.write(`${"x".repeat(Number(padding))} bad token ${first}`);
    setTimeout(() => {
      process.stderr.write(`${rest}\n`, () => process.exit(1));
    }, 50);
    return;
  }
  if (mode === "hang") {
    // Never answers initialize, ignores stdin closing and SIGTERM.
    process.on("SIGTERM", () => {});
    setInterval(() => {}, 1_000);
    return;
  }
  if (mode === "wrapper") {
    // Like npx: runs the real server as its own child and outlives SIGTERM.
    const { spawn } = await import("node:child_process");
    process.on("SIGTERM", () => {});
    spawn(process.execPath, [process.argv[1]!, "stubborn"], {
      stdio: "inherit",
    });
    return;
  }
  if (mode === "browser" || mode === "browser-stubborn") {
    // Like Playwright MCP: starts a browser of its own, which inherits its env,
    // and writes the browser's pid to the path in argv[3]. "browser-stubborn"
    // is also stubborn, under a name other suites' process lookups don't match.
    const { spawn } = await import("node:child_process");
    const { writeFileSync } = await import("node:fs");
    const browser = spawn(
      process.execPath,
      ["-e", "setInterval(() => {}, 1000)"],
      {
        stdio: "ignore",
      },
    );
    writeFileSync(process.argv[3]!, String(browser.pid));
  }
  if (mode === "stubborn" || mode === "browser-stubborn") {
    process.on("SIGTERM", () => {});
    process.stdin.on("end", () => {});
    setInterval(() => {}, 1_000);
  }
  await createFakeMcpServer({ paged: mode === "paged" }).connect(
    new StdioServerTransport(),
  );
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1])) {
  void main();
}
