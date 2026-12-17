import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { join } from "node:path";
import type {
  LanguageModelV3CallOptions,
  LanguageModelV3StreamPart,
} from "@ai-sdk/provider";
import { type ModelMessage, simulateReadableStream, tool } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { newSessionId } from "../id/id";
import type { ConsoleSessionTree } from "../session/persistence";
import type { ToolContext } from "../tools/types";
import type { ClearedToolResult } from "./contextManagement";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("./utils", async () => ({
  ...(await vi.importActual<typeof import("./utils")>("./utils")),
  getProviderModel: () => state.model,
}));
const { streamResponse } = await import("./ai");
const { rehydrateFromConsoleTree } = await import("../session/persistence");
const { fitMessagesToContext, prepareToolResults } = await import(
  "./contextManagement"
);
const { toolOutputForModel } = await import("../tools/toolOutput");

const SHOTS = 10;
const screenshot = (n: number) => `iVBORw0KGgo${n}`.padEnd(1_000_000, "A");
const shotId = (n: number) => `shot-${n}`;

/** Ten 1 MB screenshots the model has read: over the 8 MiB image budget. */
function liveHistory(): ModelMessage[] {
  const messages: ModelMessage[] = [{ role: "user", content: "Look around." }];
  for (let n = 1; n <= SHOTS; n++)
    messages.push(
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: shotId(n),
            toolName: "screenshot",
            input: {},
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: shotId(n),
            toolName: "screenshot",
            output: {
              type: "content",
              value: [
                {
                  type: "image-data",
                  data: screenshot(n),
                  mediaType: "image/png",
                },
              ],
            },
          },
        ],
      },
    );
  messages.push(
    { role: "assistant", content: "Seen them all." },
    { role: "user", content: "Now click the login button." },
  );
  return messages;
}

const done: LanguageModelV3StreamPart[] = [
  { type: "text-start", id: "t" },
  { type: "text-delta", id: "t", delta: "Clicked." },
  { type: "text-end", id: "t" },
  {
    type: "finish",
    finishReason: { unified: "stop", raw: "stop" },
    usage: {
      inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
      outputTokens: { total: 1, text: 1, reasoning: undefined },
    },
  },
];

let home: string;
let sessionPath: string;
beforeEach(() => {
  home = mkdtempSync(join(os.tmpdir(), "apex-clearing-"));
  vi.spyOn(os, "homedir").mockReturnValue(home);
  sessionPath = join(home, "session");
  mkdirSync(join(sessionPath, "logs"), { recursive: true });
});
afterEach(() => {
  vi.restoreAllMocks();
  rmSync(home, { recursive: true, force: true });
});

async function run(messages: ModelMessage[]) {
  const requests: LanguageModelV3CallOptions["prompt"][] = [];
  const prepared: ModelMessage[][] = [];
  const cleared: ClearedToolResult[] = [];
  state.model = new MockLanguageModelV3({
    doStream: async ({ prompt }) => {
      requests.push(prompt);
      return { stream: simulateReadableStream({ chunks: done }) };
    },
  });
  const stream = streamResponse({
    prompt: "",
    messages,
    model: "claude-sonnet-4-5",
    tools: {
      screenshot: tool({
        description: "screenshot",
        inputSchema: z.object({}),
        execute: async () => ({}),
      }),
    },
    sessionPath,
    silent: true,
    onContextPrepared: ({ messages }) => prepared.push(messages),
    onResultsCleared: (results) => cleared.push(...results),
  });
  for await (const _ of stream.fullStream);
  return { request: requests[0] ?? [], saved: prepared[0] ?? [], cleared };
}

const toolResults = (prompt: LanguageModelV3CallOptions["prompt"]) =>
  prompt.flatMap((message) => (message.role === "tool" ? message.content : []));

it("clears screenshots over the image budget once, and a resumed run replays exactly those clearings", async () => {
  const live = await run(liveHistory());
  // The oldest read screenshots go in one batch, until what is left is under half the budget.
  expect(live.cleared.map((c) => c.toolCallId)).toEqual(
    [1, 2, 3, 4, 5, 6].map(shotId),
  );
  const liveResults = toolResults(live.request);
  for (const { toolCallId, value } of live.cleared)
    expect(liveResults).toContainEqual(
      expect.objectContaining({ toolCallId, output: { type: "text", value } }),
    );

  // Local resume: the saved model form replays byte for byte, and nothing is decided again.
  const local = await run(live.saved.filter((m) => m.role !== "system"));
  expect(JSON.stringify(local.request)).toBe(JSON.stringify(live.request));
  expect(local.cleared).toEqual([]);

  // Console resume: each recorded clearing is replayed as the text the model was sent.
  const id = newSessionId();
  const byId = new Map(live.cleared.map((c) => [c.toolCallId, c.value]));
  const rows: { role: "user" | "assistant"; parts: unknown[] }[] = [
    { role: "user", parts: [{ type: "text", data: { text: "Look around." } }] },
  ];
  for (let n = 1; n <= SHOTS; n++)
    rows.push({
      role: "assistant",
      parts: [
        {
          type: "tool",
          toolCallId: shotId(n),
          data: {
            toolCallId: shotId(n),
            tool: "screenshot",
            state: { status: "completed", input: {}, output: "{}" },
            ...(byId.has(shotId(n)) && { cleared: byId.get(shotId(n)) }),
          },
        },
      ],
    });
  const { messages } = rehydrateFromConsoleTree(id, {
    session: {
      id,
      agentType: "pentest",
      parentSessionId: null,
      status: "completed",
    },
    messages: rows.map(({ role }, sequence) => ({
      id: `msg_${sequence}`,
      sessionId: id,
      role,
      sequence,
      stepSeq: role === "user" ? null : sequence,
      data: null,
      createdAt: "2026-12-16T00:00:00Z",
    })),
    parts: rows.flatMap(({ parts }, sequence) =>
      (parts as { type: string; toolCallId?: string; data: unknown }[]).map(
        (part, index) => ({
          id: `prt_${sequence}_${index}`,
          messageId: `msg_${sequence}`,
          sessionId: id,
          index,
          type: part.type,
          toolCallId: part.toolCallId ?? null,
          s3Key: null,
          data: part.data,
          createdAt: "2026-12-16T00:00:00Z",
        }),
      ),
    ),
    descendants: [],
  } as unknown as ConsoleSessionTree);
  const replayed = messages.flatMap((m) =>
    m.role === "tool" ? (m.content as { toolCallId: string }[]) : [],
  );
  for (const { toolCallId, value } of live.cleared)
    expect(replayed).toContainEqual(
      expect.objectContaining({ toolCallId, output: { type: "text", value } }),
    );
});

function consoleTree(
  id: ReturnType<typeof newSessionId>,
  rows: { role: "user" | "assistant"; parts: unknown[] }[],
): ConsoleSessionTree {
  return {
    session: {
      id,
      agentType: "pentest",
      parentSessionId: null,
      status: "completed",
    },
    messages: rows.map(({ role }, sequence) => ({
      id: `msg_${sequence}`,
      sessionId: id,
      role,
      sequence,
      stepSeq: role === "user" ? null : sequence,
      data: null,
      createdAt: "2026-12-16T00:00:00Z",
    })),
    parts: rows.flatMap(({ parts }, sequence) =>
      (parts as { type: string; toolCallId?: string; data: unknown }[]).map(
        (part, index) => ({
          id: `prt_${sequence}_${index}`,
          messageId: `msg_${sequence}`,
          sessionId: id,
          index,
          type: part.type,
          toolCallId: part.toolCallId ?? null,
          s3Key: null,
          data: part.data,
          createdAt: "2026-12-16T00:00:00Z",
        }),
      ),
    ),
    descendants: [],
  } as unknown as ConsoleSessionTree;
}

const toolRow = (
  toolCallId: string,
  state: Record<string, unknown>,
  cleared?: string,
  fullOutput?: unknown,
) => ({
  role: "assistant" as const,
  parts: [
    {
      type: "tool",
      toolCallId,
      data: {
        toolCallId,
        tool: "execute_command",
        state,
        ...(cleared !== undefined && { cleared }),
        ...(fullOutput !== undefined && { fullOutput }),
      },
    },
  ],
});

const resultOf = (messages: ModelMessage[], toolCallId: string) =>
  messages
    .flatMap((m) =>
      m.role === "tool" ? (m.content as { toolCallId: string }[]) : [],
    )
    .find((part) => part.toolCallId === toolCallId);

it("replays a cleared failed call as the text the model was sent", () => {
  const id = newSessionId();
  const notice = "[Earlier execute_command result cleared to free context.]";
  const { messages } = rehydrateFromConsoleTree(
    id,
    consoleTree(id, [
      { role: "user", parts: [{ type: "text", data: { text: "go" } }] },
      toolRow(
        "call_failed",
        { status: "error", input: {}, errorMessage: "exit 1" },
        notice,
      ),
    ]),
  );
  expect(resultOf(messages, "call_failed")).toEqual({
    type: "tool-result",
    toolCallId: "call_failed",
    toolName: "execute_command",
    output: { type: "text", value: notice },
  });
});

it("restores a cleared text result in a fresh directory with its notice as sent and its saved output readable", () => {
  // Eight whole 45 KB reports are more than a 100K window's history budget.
  const reports = Array.from({ length: 8 }, (_, n) =>
    `report ${n}\n`.padEnd(45_000, "x"),
  );
  const live: ModelMessage[] = [{ role: "user", content: "Scan it." }];
  for (const [i, report] of reports.entries())
    live.push(
      {
        role: "assistant",
        content: [
          {
            type: "tool-call",
            toolCallId: `call_${i}`,
            toolName: "execute_command",
            input: {},
          },
        ],
      },
      {
        role: "tool",
        content: [
          {
            type: "tool-result",
            toolCallId: `call_${i}`,
            toolName: "execute_command",
            output: { type: "text", value: report },
          },
        ],
      },
    );
  live.push(
    { role: "assistant", content: "Read them." },
    { role: "user", content: "Next." },
  );
  const cleared: ClearedToolResult[] = [];
  const fitted = fitMessagesToContext(live, {
    contextWindow: 100_000,
    maxOutputTokens: 4_000,
    sessionPath,
    onCleared: (results) => cleared.push(...results),
  });
  const [first] = cleared;
  expect(first?.value).toMatch(/Full output saved as tool-output:/);

  // A fresh home: nothing the live run saved is there.
  vi.mocked(os.homedir).mockReturnValue(mkdtempSync(join(home, "fresh-")));
  const id = newSessionId();
  const byId = new Map(cleared.map((c) => [c.toolCallId, c.value]));
  const restored = rehydrateFromConsoleTree(
    id,
    consoleTree(id, [
      { role: "user", parts: [{ type: "text", data: { text: "Scan it." } }] },
      ...reports.map((report, i) =>
        toolRow(
          `call_${i}`,
          { status: "completed", input: {}, output: report },
          byId.get(`call_${i}`),
        ),
      ),
    ]),
  );

  expect(JSON.stringify(resultOf(restored.messages, first!.toolCallId))).toBe(
    JSON.stringify(resultOf(fitted.messages, first!.toolCallId)),
  );
  const reference = first!.value.match(/tool-output:([0-9a-f-]{36})/)?.[1];
  expect(
    readFileSync(
      join(restored.rootPath, "logs", "tool-output", `${reference}.txt`),
      "utf8",
    ),
  ).toBe(reports[0]);
});

it("keeps a cleared notice whose full output the tree does not hold, and writes nothing", () => {
  const id = newSessionId();
  const notice =
    "[Earlier execute_command result cleared to free context. Full output saved as tool-output:3ed6c5da-9e35-4ede-ab92-fd0f8e7c6bd9; read it with read_file or grep if you need it again.]";
  const restored = rehydrateFromConsoleTree(
    id,
    consoleTree(id, [
      { role: "user", parts: [{ type: "text", data: { text: "go" } }] },
      toolRow(
        "call_big",
        {
          status: "completed",
          input: {},
          output: { s3Key: "outputs/call_big", preview: "head..." },
        },
        notice,
      ),
    ]),
  );
  expect(resultOf(restored.messages, "call_big")).toMatchObject({
    output: { type: "text", value: notice },
  });
  expect(existsSync(join(restored.rootPath, "logs", "tool-output"))).toBe(
    false,
  );
});

describe("a result the tool bounded itself", () => {
  const scan = {
    success: true,
    error: "",
    stdout: Array.from({ length: 4_000 }, (_, i) => `port ${i} open`).join(
      "\n",
    ),
  };

  /** Live: the tool saves the full output and sends a preview naming it. */
  async function boundedLive(output: typeof scan = scan) {
    const preview = await toolOutputForModel(
      {
        session: { rootPath: sessionPath, logsPath: join(sessionPath, "logs") },
      } as ToolContext,
      "call_scan",
      output,
    );
    if (preview.type !== "text") throw new Error("expected a bounded preview");
    const id = preview.value.match(/tool-output:([0-9a-f-]{36})/)?.[1];
    const saved = readFileSync(
      join(sessionPath, "logs", "tool-output", `${id}.txt`),
      "utf8",
    );
    return { preview: preview.value, id, saved };
  }

  function restore(rows: { role: "user" | "assistant"; parts: unknown[] }[]) {
    vi.mocked(os.homedir).mockReturnValue(mkdtempSync(join(home, "fresh-")));
    const id = newSessionId();
    return rehydrateFromConsoleTree(
      id,
      consoleTree(id, [
        { role: "user", parts: [{ type: "text", data: { text: "Scan it." } }] },
        ...rows,
      ]),
    );
  }
  const savedFile = (rootPath: string, id?: string) =>
    join(rootPath, "logs", "tool-output", `${id}.txt`);

  it("restores the file its preview names, with the full output, when it was never cleared", async () => {
    const live = await boundedLive();
    const restored = restore([
      toolRow(
        "call_scan",
        { status: "completed", input: {}, output: live.preview },
        undefined,
        scan,
      ),
    ]);
    expect(resultOf(restored.messages, "call_scan")).toMatchObject({
      output: { type: "text", value: live.preview },
    });
    expect(readFileSync(savedFile(restored.rootPath, live.id), "utf8")).toBe(
      live.saved,
    );
  });

  it("restores the same file when the preview was later cleared, replaying the notice as sent", async () => {
    const live = await boundedLive();
    const [, toolMessage] = prepareToolResults(
      [
        { role: "user", content: "Scan it." },
        {
          role: "tool",
          content: [
            {
              type: "tool-result",
              toolCallId: "call_scan",
              toolName: "execute_command",
              output: { type: "text", value: live.preview },
            },
          ],
        },
      ],
      {
        maxBytes: 50 * 1024,
        sessionPath,
        cleared: new Set(["call_scan"]),
      },
    );
    const notice = (toolMessage?.content as { output: { value: string } }[])[0]
      ?.output.value;
    expect(notice).toContain(`tool-output:${live.id}`);
    const restored = restore([
      toolRow(
        "call_scan",
        { status: "completed", input: {}, output: live.preview },
        notice,
        scan,
      ),
    ]);
    expect(resultOf(restored.messages, "call_scan")).toMatchObject({
      output: { type: "text", value: notice },
    });
    expect(readFileSync(savedFile(restored.rootPath, live.id), "utf8")).toBe(
      live.saved,
    );
  });

  it("replaces a partial file on a retried restore with the whole output", async () => {
    const live = await boundedLive();
    const rows = [
      toolRow(
        "call_scan",
        { status: "completed", input: {}, output: live.preview },
        undefined,
        scan,
      ),
    ];
    vi.mocked(os.homedir).mockReturnValue(mkdtempSync(join(home, "fresh-")));
    const id = newSessionId();
    const tree = consoleTree(id, [
      { role: "user", parts: [{ type: "text", data: { text: "Scan it." } }] },
      ...rows,
    ]);
    const first = rehydrateFromConsoleTree(id, tree);
    // What a write that failed partway leaves behind.
    writeFileSync(
      savedFile(first.rootPath, live.id),
      live.saved.slice(0, 8_192),
    );

    const retried = rehydrateFromConsoleTree(id, tree);
    expect(readFileSync(savedFile(retried.rootPath, live.id), "utf8")).toBe(
      live.saved,
    );
  });

  it("restores an execute_command result whose truncation flags were left unset, as its stored JSON holds it", async () => {
    // Console's tool server leaves both flags unset; JSON drops them.
    const command = {
      ...scan,
      command: "nmap -p- 10.0.0.5",
      exitCode: 0,
      stdoutTruncated: undefined,
      stderrTruncated: undefined,
    };
    const live = await boundedLive(command);
    expect(live.saved).not.toContain("undefined");
    const restored = restore([
      toolRow(
        "call_scan",
        { status: "completed", input: {}, output: live.preview },
        undefined,
        JSON.parse(JSON.stringify(command)),
      ),
    ]);
    expect(readFileSync(savedFile(restored.rootPath, live.id), "utf8")).toBe(
      live.saved,
    );
  });

  it("writes nothing when the tree holds only the preview", async () => {
    const live = await boundedLive();
    const restored = restore([
      toolRow("call_scan", {
        status: "completed",
        input: {},
        output: live.preview,
      }),
    ]);
    expect(resultOf(restored.messages, "call_scan")).toMatchObject({
      output: { type: "text", value: live.preview },
    });
    expect(existsSync(savedFile(restored.rootPath, live.id))).toBe(false);
  });
});
