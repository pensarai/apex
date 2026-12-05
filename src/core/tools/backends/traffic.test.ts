import { mkdtemp, readdir, readFile, rm, stat } from "node:fs/promises";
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
import { CredentialManager } from "../../credentials";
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
    activeToolNames: ["http_request", "read_traffic"],
    agentCwd: root,
    eventBus: { emit: vi.fn() },
  } as unknown as ToolContext;
  return { ctx, root };
}

describe("traffic tool boundaries", () => {
  it.each([
    "owner",
    "judge",
  ])("captures HTTP once and enforces replay policy for %s", async (reader) => {
    const { ctx } = await fixture();
    const methods: string[] = [];
    const server = createServer((req, res) => {
      methods.push(req.method!);
      req.resume();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('"retained response"');
    });
    servers.push(server);
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("No server address");
    const url = `http://127.0.0.1:${address.port}/api`;
    let tool = httpRequest(ctx);
    const options = { toolCallId: "first", messages: [] };
    const first = await tool.execute!(
      {
        url,
        method: "POST",
        headers: JSON.stringify({ "Content-Type": "application/json" }),
        body: '"first"',
        followRedirects: false,
        toolCallDescription: "Capture",
      },
      options,
    );
    if (!first || typeof first !== "object" || !("traffic" in first))
      throw new Error("Missing traffic result");
    const response = first as { traffic: { id: string }; body: string };
    const readCtx =
      reader === "judge"
        ? { ...ctx, subagentId: "judge", trafficReadOwner: "root" }
        : ctx;
    tool = httpRequest(readCtx);
    expect(response.body).toBe("");
    expect(ctx.eventBus!.emit).not.toHaveBeenCalled();
    const read = await localTraffic(readCtx)!.read({
      id: response.traffic.id,
      section: "responseBody",
    });
    expect(read.content).toBe('"retained response"');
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
    ctx.session.targets = [url];
    const outsideScope = await tool.execute!(
      {
        requestRef: response.traffic.id,
        url: "https://outside.example.test/api",
        method: undefined,
        followRedirects: false,
        toolCallDescription: "Reject replay outside current scope",
      },
      options,
    );
    expect(outsideScope).toMatchObject({
      success: false,
      status: 0,
      error: expect.stringContaining("scope"),
    });
    ctx.session.config!.allowDestructiveActions = false;
    const destructive = await tool.execute!(
      {
        requestRef: response.traffic.id,
        url: undefined,
        method: "DELETE",
        followRedirects: false,
        toolCallDescription: "Reject destructive replay",
      },
      options,
    );
    expect(destructive).toMatchObject({ success: false, status: 0 });
    expect(methods).toEqual(["POST", "POST"]);
    ctx.session.config!.allowDestructiveActions = true;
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

  it.each([
    "specialist",
    "capture-failure",
  ])("preserves HTTP evidence for %s without a usable reader", async (mode) => {
    const { ctx } = await fixture();
    if (mode === "specialist") {
      ctx.subagentId = "finding-judge";
      ctx.activeToolNames = ["http_request", "read_file", "response"];
    } else {
      vi.spyOn(localTraffic(ctx)!, "capture").mockResolvedValue({
        state: "degraded",
      });
    }
    const server = createServer((_req, res) => {
      res.writeHead(200, {
        "Content-Type": "text/plain",
        "X-Proof": "available",
      });
      res.end("evidence required by judge");
    });
    servers.push(server);
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("Missing fixture address");
    const result = await httpRequest(ctx).execute!(
      {
        url: `http://127.0.0.1:${address.port}/proof`,
        method: "GET",
        followRedirects: false,
        toolCallDescription: "Validate evidence",
      },
      { toolCallId: "judge", messages: [] },
    );
    expect(result).toMatchObject({
      success: true,
      body: "evidence required by judge",
      headers: { "x-proof": "available" },
    });
    if (mode === "specialist")
      expect((await localTraffic(ctx)!.search({})).rows).toHaveLength(1);
  });

  it.each([
    "http_request",
    "readability",
  ])("captures redirects only for http_request: %s", async (mode) => {
    const { ctx } = await fixture();
    const html =
      "<html><head><title>Proof</title></head><body>raw evidence</body></html>";
    const server = createServer((req, res) => {
      if (req.url === "/old") res.writeHead(302, { Location: "/new" }).end();
      else
        res
          .writeHead(200, {
            "Content-Type": "text/html",
            "X-Proof": "retained",
          })
          .end(html);
    });
    servers.push(server);
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("Missing fixture address");
    const origin = `http://127.0.0.1:${address.port}`;
    const result = await LocalBackends(ctx).http.request({
      url: `${origin}/old`,
      followRedirects: true,
      ...(mode === "readability" ? { extract: "readability" as const } : {}),
    });
    expect(result).toMatchObject({ success: true, url: `${origin}/new` });
    const store = localTraffic(ctx)!;
    const rows = (await store.search({})).rows;
    if (mode === "readability") {
      expect(result.body).toContain("raw evidence");
      expect(result.traffic).toBeUndefined();
      expect(rows).toEqual([]);
      return;
    }
    expect(rows.map(({ url, status }) => ({ url, status }))).toEqual([
      { url: `${origin}/old`, status: 302 },
      { url: `${origin}/new`, status: 200 },
    ]);
    const final = JSON.parse(
      await readFile(join(store.directory, `${rows[1]!.id}.json`), "utf8"),
    );
    expect(final.redirectOf).toBe(rows[0]!.id);
    expect(final.requestBody).toMatchObject({ text: "", state: "complete" });
    expect(final.responseBody).toMatchObject({ text: "", state: "omitted" });
    expect(final.responseHeaders).toContainEqual({
      name: "x-proof",
      value: "retained",
    });
  });

  it("redacts decoded credentials in URL paths, query values and form fields before storage", async () => {
    const { ctx, root } = await fixture();
    const secret = "fixture+secret/value with space";
    ctx.secretValues = [secret];
    const encoded = encodeURIComponent(secret);
    const store = localTraffic(ctx)!;
    const result = await store.capture({
      source: "http",
      method: "POST",
      url: `https://example.test/${encoded}?note=${encoded}&note=safe`,
      requestHeaders: [
        { name: "content-type", value: "application/x-www-form-urlencoded" },
      ],
      requestBody: new URLSearchParams([
        ["note", secret],
        ["note", "safe"],
      ]).toString(),
    });
    const snapshot = {
      content: await readFile(
        join(store.directory, `${result.id}.json`),
        "utf8",
      ),
    };
    const saved = JSON.parse(snapshot.content);
    expect(decodeURIComponent(saved.url)).not.toContain(secret);
    expect(new URL(saved.url).searchParams.getAll("note")).toEqual([
      "[REDACTED]",
      "safe",
    ]);
    expect(new URLSearchParams(saved.requestBody.text).getAll("note")).toEqual([
      "[REDACTED]",
      "safe",
    ]);
    expect(saved).toMatchObject({
      urlRedacted: true,
      requestBody: { state: "redacted" },
    });
    expect(snapshot.content).not.toContain(encoded);
    expect(
      await readFile(join(root, "traffic", "index.jsonl"), "utf8"),
    ).not.toContain(encoded);
    await expect(store.resolveRequest(result.id!)).rejects.toThrow();
    expect(
      await store.resolveRequest(result.id!, {
        url: "https://example.test/safe",
        body: "note=replacement",
      }),
    ).toMatchObject({ body: "note=replacement" });
  });

  it.each([
    "http",
    "browser",
  ] as const)("keeps credentials and common encodings out of persisted %s artifacts", async (source) => {
    const { ctx, root } = await fixture();
    ctx.credentialManager = new CredentialManager();
    const store = localTraffic(ctx)!;
    const known = 'fixture+value/with space"';
    ctx.credentialManager.add({ password: known });
    ctx.secretValues = ["runtime-fixture-value"];
    ctx.session.config!.headers = { "X-Custom": "configured-fixture-value" };
    const variants = [
      known,
      encodeURIComponent(known),
      encodeURIComponent(encodeURIComponent(known)),
      encodeURIComponent(known).replace(/%[0-9A-F]{2}/g, (value) =>
        value.toLowerCase(),
      ),
      Buffer.from(known).toString("base64"),
      Buffer.from(known).toString("base64url"),
      ...ctx.secretValues,
      "configured-fixture-value",
      "issued-bearer-value",
      "basic-password-value",
      "issued-cookie-value",
      "issued-response-value",
      "issued-query-value",
      "issued-json-value",
    ];
    const captured = await store.capture({
      source,
      url: `https://example.test/${encodeURIComponent(known)}?token=issued-query-value`,
      method: "POST",
      requestHeaders: [
        { name: "Authorization", value: "Bearer issued-bearer-value" },
        {
          name: "Proxy-Authorization",
          value: `Basic ${Buffer.from("fixture-user:basic-password-value").toString("base64")}`,
        },
        { name: "Cookie", value: "sid=issued-cookie-value; preference=dark" },
        { name: "Content-Type", value: "application/json" },
      ],
      responseHeaders: [
        {
          name: "Set-Cookie",
          value: "sid=issued-response-value; HttpOnly; Secure",
        },
        { name: "Content-Type", value: "application/json" },
        { name: "Location", value: "/callback?code=oauth-fixture-value" },
      ],
      requestBody: JSON.stringify({
        password: "issued-json-value",
        reflected: variants,
      }),
      responseBody: JSON.stringify({ reflected: variants }),
    });
    expect(captured.id).toBeTruthy();
    const directory = join(root, "traffic");
    const saved = (
      await Promise.all(
        (
          await readdir(directory)
        ).map((name) => readFile(join(directory, name), "utf8")),
      )
    ).join("\n");
    for (const value of [...variants, "oauth-fixture-value"])
      expect(saved).not.toContain(value);
    const snapshot = {
      content: await readFile(
        join(store.directory, `${captured.id}.json`),
        "utf8",
      ),
    };
    for (const value of variants) expect(snapshot.content).not.toContain(value);
    if (process.platform !== "win32") {
      expect(
        (await stat(join(directory, `${captured.id}.json`))).mode & 0o777,
      ).toBe(0o600);
      expect((await stat(directory)).mode & 0o777).toBe(0o700);
    }
    await expect(store.resolveRequest(captured.id!)).rejects.toThrow();
  });

  it("writes nothing when the credential scrubber fails", async () => {
    const { ctx, root } = await fixture();
    ctx.credentialManager = new CredentialManager();
    vi.spyOn(ctx.credentialManager, "listReferences").mockImplementation(() => {
      throw new Error("fixture-value");
    });
    const result = await localTraffic(ctx)!.capture({
      source: "http",
      url: "https://example.test/",
      method: "GET",
      responseBody: "fixture-value",
    });
    expect(result).toEqual({
      state: "degraded: traffic could not be retained",
    });
    expect(await readdir(root)).toEqual([]);
  });

  it("does not expose local traffic capture or replay for classic sandboxes", async () => {
    const { ctx } = await fixture();
    ctx.sandbox = { type: "linux" } as ToolContext["sandbox"];
    expect(trafficAvailable(ctx)).toBe(false);
    expect(localTraffic(ctx)).toBeUndefined();
    expect(LocalBackends(ctx).traffic).toBeUndefined();
    const { OffensiveSecurityAgent } = await import(
      "../../agents/offSecAgent/offensiveSecurityAgent"
    );
    expect(() => new OffensiveSecurityAgent(ctx as never)).toThrow(
      "classic sandbox capture is not supported",
    );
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
