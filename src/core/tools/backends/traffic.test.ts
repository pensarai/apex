import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { httpRequest } from "../../agents/offSecAgent/tools/httpRequest";
import {
  readTraffic,
  searchTraffic,
  trafficAvailable,
} from "../../agents/offSecAgent/tools/traffic";
import type { ToolContext } from "../../agents/offSecAgent/tools/types";
import { LocalBackends } from "./local";
import { localTraffic } from "./traffic";

const roots: string[] = [];
const servers: Server[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true })),
  );
});
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "apex-capture-"));
  roots.push(root);
  const ctx = {
    session: {
      rootPath: root,
      logsPath: join(root, "logs"),
      targets: [],
      config: { traffic: { enabled: true }, allowDestructiveActions: true },
    },
    agentCwd: root,
    eventBus: { emit: vi.fn() },
  } as unknown as ToolContext;
  return { ctx, root };
}

describe("traffic tool boundaries", () => {
  it("captures HTTP once, suppresses body context, and replays the captured method through dispatch", async () => {
    const { ctx } = await fixture();
    const methods: string[] = [];
    const server = createServer((req, res) => {
      methods.push(req.method!);
      req.resume();
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("retained response");
    });
    servers.push(server);
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("No server address");
    const url = `http://127.0.0.1:${address.port}/api`;
    const tool = httpRequest(ctx);
    const options = { toolCallId: "first", messages: [] };
    const first = await tool.execute!(
      {
        url,
        method: "POST",
        body: "first",
        followRedirects: false,
        toolCallDescription: "Capture",
      },
      options,
    );
    if (!first || typeof first !== "object" || !("traffic" in first))
      throw new Error("Missing traffic result");
    const response = first as { traffic: { id: string }; body: string };
    expect(response.body).toBe("");
    expect(ctx.eventBus!.emit).not.toHaveBeenCalled();
    const read = await localTraffic(ctx)!.read({
      id: response.traffic.id,
      section: "responseBody",
    });
    expect(read.content).toBe("retained response");
    await tool.execute!(
      {
        requestRef: response.traffic.id,
        url: undefined,
        method: undefined,
        followRedirects: false,
        toolCallDescription: "Replay",
      },
      { ...options, toolCallId: "second" },
    );
    expect(methods).toEqual(["POST", "POST"]);
    vi.spyOn(localTraffic(ctx)!, "capture").mockResolvedValue({
      state: "degraded",
    });
    const failedCapture = await LocalBackends(ctx).http.request({
      url,
      method: "POST",
      body: "last",
    });
    expect(failedCapture.traffic?.state).toBe("degraded");
    expect(methods).toEqual(["POST", "POST", "POST"]);
  });

  it("does not create a local fallback for injected backends", async () => {
    const { ctx } = await fixture();
    ctx.backends = {} as ToolContext["backends"];
    expect(trafficAvailable(ctx)).toBe(false);
    expect(localTraffic(ctx)).toBeUndefined();
  });

  it("enforces output budgets on injected and code-mode tool execution too", async () => {
    const { ctx } = await fixture();
    ctx.backends = {
      traffic: {
        search: async () => "x".repeat(100000),
        read: async () => "x".repeat(100000),
      },
    } as unknown as ToolContext["backends"];
    const options = { toolCallId: "read", messages: [] };
    const searched = await searchTraffic(ctx).execute!({}, options);
    const read = await readTraffic(ctx).execute!(
      { id: "00000000-0000-4000-8000-000000000000" },
      options,
    );
    expect(JSON.stringify(searched).length).toBeLessThan(4096);
    expect(JSON.stringify(read).length).toBeLessThan(12288);
    expect(searched).toHaveProperty("error");
    expect(read).toHaveProperty("error");
  });
});
