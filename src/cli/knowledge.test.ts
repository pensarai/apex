import { createServer } from "node:http";
import { format } from "node:util";
import { describe, expect, it, vi } from "vitest";
import { config } from "../core/config";
import { runKnowledgeCommand } from "./knowledge";

const ID = "33333333-3333-4333-8333-333333333333";

async function run(args: string[], apiUrl?: string) {
  let stdout = "";
  let stderr = "";
  const log = vi.spyOn(console, "log").mockImplementation((...parts) => {
    stdout += `${format(...parts)}\n`;
  });
  const error = vi.spyOn(console, "error").mockImplementation((...parts) => {
    stderr += `${format(...parts)}\n`;
  });
  const getConfig = vi.spyOn(config, "get").mockImplementation(async () => {
    if (!apiUrl) throw new Error("Unexpected API request");
    return { responsibleUseAccepted: false, pensarAPIKey: "test-key" };
  });
  const previousExitCode = process.exitCode;
  process.exitCode = undefined;
  if (apiUrl) vi.stubEnv("PENSAR_API_URL", apiUrl);
  try {
    await runKnowledgeCommand(args);
    return { status: Number(process.exitCode ?? 0), stdout, stderr };
  } finally {
    process.exitCode = previousExitCode;
    vi.unstubAllEnvs();
    getConfig.mockRestore();
    error.mockRestore();
    log.mockRestore();
  }
}

async function captureRequest(args: string[]) {
  let request: { method?: string; url?: string; body: unknown } | undefined;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf-8");
      request = {
        method: req.method,
        url: req.url,
        body: raw ? JSON.parse(raw) : undefined,
      };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: ID }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string")
    throw new Error("no port");
  try {
    const { status } = await run(args, `http://127.0.0.1:${address.port}`);
    expect(status).toBe(0);
  } finally {
    server.close();
  }
  if (!request) throw new Error("CLI sent no request");
  return request;
}

describe("pensar knowledge CLI", () => {
  it("documents that writes need a user login", async () => {
    const { status, stdout } = await run(["--help"]);
    expect(status).toBe(0);
    expect(stdout).toContain("require a user login");
  });

  it("lists with filters", async () => {
    const req = await captureRequest([
      "--category",
      "user_note",
      "--status",
      "active",
      "--tag",
      "auth,api",
    ]);
    expect(req.method).toBe("GET");
    expect(req.url).toBe(
      "/knowledge?category=user_note&status=active&tags=auth%2Capi",
    );
  });

  it("adds an entry", async () => {
    const req = await captureRequest([
      "add",
      "--title",
      "Stack",
      "--content",
      "Next.js on Lambda",
      "--category",
      "technology_context",
      "--tag",
      "infra",
    ]);
    expect(req).toMatchObject({
      method: "POST",
      url: "/knowledge",
      body: {
        title: "Stack",
        content: "Next.js on Lambda",
        category: "technology_context",
        tags: ["infra"],
      },
    });
  });

  it("updates an entry", async () => {
    const req = await captureRequest(["update", ID, "--status", "stale"]);
    expect(req).toMatchObject({
      method: "PATCH",
      url: `/knowledge/${ID}`,
      body: { status: "stale" },
    });
  });

  it("archives an entry", async () => {
    const req = await captureRequest(["archive", ID]);
    expect(req).toMatchObject({ method: "DELETE", url: `/knowledge/${ID}` });
  });

  it("requires title, content and category to add", async () => {
    const { status, stderr } = await run(["add", "--title", "x"]);
    expect(status).toBe(1);
    expect(stderr).toContain("--title, --content and --category are required");
  });

  it("rejects an unknown category before calling the API", async () => {
    const { status, stderr } = await run(["add", "--category", "nope"]);
    expect(status).toBe(1);
    expect(stderr).toContain('invalid --category "nope"');
  });

  it("requires an id for get", async () => {
    const { status, stderr } = await run(["get"]);
    expect(status).toBe(1);
    expect(stderr).toContain("entry ID is required");
  });
});
