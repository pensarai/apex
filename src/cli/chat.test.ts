import { spawn } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const cli = join(import.meta.dirname, "..", "cli.ts");
const workspaceId = "test-workspace";
const session = {
  sessionId: "ses_123",
  title: "Existing chat",
  status: "paused",
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:01Z",
};
const transcript = {
  ...session,
  turn: { jobId: "test-job", status: "running" },
  failure: null,
  pendingApprovals: [{ toolCallId: "call_1", toolName: "proposed_change" }],
  messages: [
    {
      id: "msg_1",
      role: "user",
      sequence: 1,
      text: "My question",
      createdAt: session.createdAt,
    },
    {
      id: "msg_2",
      role: "assistant",
      sequence: 2,
      text: "The reply",
      createdAt: session.updatedAt,
    },
  ],
};

type Reply = { status: number; body: unknown };
type Responder = (request: string, body: unknown) => Reply;

async function run(
  args: string[],
  response: Responder | Record<string, unknown> | unknown[] | null,
  responseStatus = 200,
) {
  const payload = Buffer.from(
    JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 3600 }),
  ).toString("base64url");
  const token = `test-header.${payload}.test-signature`;
  const requests: unknown[] = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : undefined;
    const request = `${req.method} ${req.url}`;
    requests.push({
      request,
      ...(body === undefined ? {} : { body }),
      authorization: req.headers.authorization,
      workspaceId: req.headers["x-workspace-id"],
    });
    const reply =
      typeof response === "function"
        ? (response as Responder)(request, body)
        : { status: responseStatus, body: response };
    res.writeHead(reply.status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(reply.body));
  });
  const home = await mkdtemp(join(tmpdir(), "pensar-chat-"));
  try {
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", resolve),
    );
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("No HTTP port");
    const configDir = join(home, ".pensar");
    await mkdir(configDir);
    await writeFile(
      join(configDir, "config.json"),
      JSON.stringify({ accessToken: token, workspaceId }),
    );
    const child = spawn("bun", [cli, "chat", ...args], {
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        PENSAR_API_KEY: "",
        PENSAR_API_URL: `http://127.0.0.1:${address.port}`,
      },
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 10_000,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      stderr += chunk;
    });
    const status = await new Promise<number | null>((resolve, reject) => {
      child.on("error", reject);
      child.on("close", resolve);
    });
    return {
      status,
      stdout,
      stderr,
      requests,
      authorization: `Bearer ${token}`,
    };
  } finally {
    server.close();
    await rm(home, { recursive: true, force: true });
  }
}

describe("pensar chat", () => {
  it("lists workspace chats using the signed-in user's credentials", async () => {
    const result = await run(["--list"], [session]);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("ses_123  Existing chat  [paused]");
    expect(result.requests).toEqual([
      {
        request: "GET /chat/sessions",
        authorization: result.authorization,
        workspaceId,
      },
    ]);
  });

  it("prints the transcript and directs decisions to Console without sending a message", async () => {
    const result = await run(["--session", session.sessionId], transcript);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("Session: ses_123");
    expect(result.stdout).toContain("user: My question\nassistant: The reply");
    expect(result.stdout).toContain(
      "Pending approvals must be decided in Console:",
    );
    expect(result.stdout).toContain("proposed_change (call_1)");
    expect(result.requests).toEqual([
      {
        request: "GET /chat/sessions/ses_123",
        authorization: result.authorization,
        workspaceId,
      },
    ]);
  });

  it.each([
    { args: ["--list", "--json"], response: [session] },
    { args: ["--session", session.sessionId, "--json"], response: transcript },
  ])("returns just the requested JSON", async ({ args, response }) => {
    const result = await run(args, response);
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toEqual(response);
  });

  it("rejects conflicting options before making requests", async () => {
    const result = await run(["--list", "--session", session.sessionId], null);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Choose either --list or --session <id>.");
    expect(result.requests).toEqual([]);
  });

  it("surfaces a missing or inaccessible session", async () => {
    const result = await run(
      ["--session", session.sessionId],
      { error: "Chat session not found" },
      404,
    );
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("API error (404): Chat session not found");
  });

  describe("sending a message", () => {
    it("does not route literal operator and global flags after --", async () => {
      const result = await run(
        ["--session", "ses_123", "--", "-p", "--quiet", "text"],
        { error: "A turn is already in flight" },
        409,
      );
      expect(result.stderr).toContain("API error (409)");
      expect(result.requests).toHaveLength(1);
      expect(result.requests[0]).toMatchObject({
        request: "POST /chat/sessions/ses_123/messages",
        body: { message: "-p --quiet text" },
      });
    });

    const question = {
      id: "msg_3",
      role: "user",
      sequence: 3,
      text: "Next question",
      createdAt: session.updatedAt,
    };
    const answer = {
      id: "msg_4",
      role: "assistant",
      sequence: 4,
      text: "Next answer",
      createdAt: session.updatedAt,
    };
    const read = (
      status: string,
      messages: unknown[],
      extra: Record<string, unknown> = {},
    ) => ({
      ...transcript,
      turn: { jobId: "job_2", status },
      pendingApprovals: [],
      messages,
      ...extra,
    });

    it("starts a new chat and prints only the reply once the turn completes", async () => {
      let polls = 0;
      const result = await run(
        ["What is exposed?", "--interval", "0.1"],
        (request) => {
          if (request === "POST /chat/sessions") {
            return {
              status: 201,
              body: {
                sessionId: "ses_new",
                messageId: "msg_3",
                jobId: "job_2",
              },
            };
          }
          polls += 1;
          return polls === 1
            ? {
                status: 200,
                body: read("running", [...transcript.messages, question]),
              }
            : { status: 200, body: read("completed", [answer]) };
        },
      );
      expect(result.status).toBe(0);
      expect(result.stdout).toBe(
        [
          "Session: ses_new",
          "Next answer",
          'Continue: pensar chat --session ses_new "<message>"',
          "",
        ].join("\n"),
      );
      expect(result.requests).toEqual([
        {
          request: "POST /chat/sessions",
          body: { message: "What is exposed?" },
          authorization: result.authorization,
          workspaceId,
        },
        {
          request: "GET /chat/sessions/ses_new?jobId=job_2",
          authorization: result.authorization,
          workspaceId,
        },
        {
          request: "GET /chat/sessions/ses_new?jobId=job_2&after=3",
          authorization: result.authorization,
          workspaceId,
        },
      ]);
    });

    it("continues a chat and stops at a call waiting for approval in Console", async () => {
      const result = await run(
        ["--session", "ses_123", "Launch", "a", "pentest"],
        (request) =>
          request === "POST /chat/sessions/ses_123/messages"
            ? { status: 202, body: { messageId: "msg_3", jobId: "job_2" } }
            : {
                status: 200,
                body: read("running", [question, answer], {
                  pendingApprovals: [
                    { toolCallId: "call_9", toolName: "dispatch_pentest" },
                  ],
                }),
              },
      );
      expect(result.status).toBe(0);
      expect(result.requests[0]).toMatchObject({
        request: "POST /chat/sessions/ses_123/messages",
        body: { message: "Launch a pentest" },
      });
      expect(result.stdout).toContain("Next answer");
      expect(result.stdout).toContain(
        "Pending approvals must be decided in Console:\n  dispatch_pentest (call_9)",
      );
      expect(result.stdout).not.toContain("Still running");
    });

    it("reports a failed turn", async () => {
      const result = await run(["--session", "ses_123", "hi"], (request) =>
        request.startsWith("POST")
          ? { status: 202, body: { messageId: "msg_3", jobId: "job_2" } }
          : {
              status: 200,
              body: read("failed", [question], { failure: "Could not finish" }),
            },
      );
      expect(result.status).toBe(1);
      expect(result.stdout).toContain("Turn failed: Could not finish");
    });

    it.each([
      "failed",
      "dispatch_failed",
      "cancelled",
    ])("exits non-zero for %s in text and JSON mode", async (status) => {
      const final = read(status, [question]);
      const respond: Responder = (request) =>
        request.startsWith("POST")
          ? { status: 202, body: { messageId: "msg_3", jobId: "job_2" } }
          : { status: 200, body: final };
      const args = ["--session", "ses_123", "hi"];
      const [plain, json] = await Promise.all([
        run(args, respond),
        run([...args, "--json"], respond),
      ]);
      expect(plain.status).toBe(1);
      expect(plain.stdout).toContain(
        `Turn ended with status ${status}; Console did not provide a reason.`,
      );
      expect(json.status).toBe(1);
      expect(JSON.parse(json.stdout)).toEqual(final);
    });

    it("surfaces a turn already in flight", async () => {
      const result = await run(
        ["--session", "ses_123", "hi"],
        {
          error: "A turn is already in flight",
        },
        409,
      );
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("API error (409)");
      expect(result.requests).toHaveLength(1);
    });

    it("rejects --list with a message before making requests", async () => {
      const result = await run(["--list", "hi"], null);
      expect(result.status).toBe(1);
      expect(result.requests).toEqual([]);
    });

    it.each([
      "",
      "  ",
    ])("rejects an explicitly empty message instead of reading the transcript", async (message) => {
      const result = await run(["--session", "ses_123", message], null);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("Chat message must not be empty.");
      expect(result.requests).toEqual([]);
    });
  });
});
