import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type {
  LanguageModelV3CallOptions,
  LanguageModelV3StreamPart,
} from "@ai-sdk/provider";
import { simulateReadableStream } from "ai";
import { MockLanguageModelV3 } from "ai/test";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const state: { model?: MockLanguageModelV3 } = {};
vi.mock("../ai/utils", async () => ({
  ...(await vi.importActual<typeof import("../ai/utils")>("../ai/utils")),
  getProviderModel: () => state.model,
}));

import { AgentEventBus, type AgentEventMap } from "../eventBus";
import type { SessionInfo } from "../session";
import type { ToolBackends } from "../tools/backends/types";
import { InProcessInbox, registerInbox } from "./inProcessInbox";
import { resetRuntimeFactsCache } from "./runtimeContext";
import { createInProcessSubagentSpawner } from "./subagentSpawner";

const PARENT = "ses_parent";
const CHILD = "ses_child";
let rootPath: string;
let unregisterParent: () => void;

type Request = Pick<LanguageModelV3CallOptions, "prompt" | "tools">;

function stream(chunks: LanguageModelV3StreamPart[], tools = false) {
  return {
    stream: simulateReadableStream<LanguageModelV3StreamPart>({
      chunks: [
        { type: "stream-start", warnings: [] },
        ...chunks,
        {
          type: "finish",
          finishReason: {
            unified: tools ? "tool-calls" : "stop",
            raw: tools ? "tool_calls" : "stop",
          },
          usage: {
            inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
            outputTokens: { total: 1, text: 1, reasoning: undefined },
          },
        },
      ],
    }),
  };
}
const text = (delta: string) =>
  stream([
    { type: "text-start", id: "t" },
    { type: "text-delta", id: "t", delta },
    { type: "text-end", id: "t" },
  ]);
const command = (id: string, command: string) =>
  stream(
    [
      {
        type: "tool-call",
        toolCallId: id,
        toolName: "execute_command",
        input: JSON.stringify({ command, toolCallDescription: id }),
      },
    ],
    true,
  );

function recording(requests: Request[], replies: (() => unknown)[]) {
  return new MockLanguageModelV3({
    doStream: async ({ prompt, tools }) => {
      requests.push(structuredClone({ prompt, tools }));
      return replies.shift()?.() as never;
    },
  });
}

const breakpointAt = (request: Request) =>
  request.prompt.flatMap((message, i) =>
    message.providerOptions?.anthropic?.cacheControl ? [i] : [],
  );

/** A message as sent, minus the moving last-message breakpoint caching.ts adds per request. */
function withoutBreakpoint(message: Request["prompt"][number]) {
  const { cacheControl: _, ...anthropic } =
    message.providerOptions?.anthropic ?? {};
  return {
    ...message,
    providerOptions: { ...message.providerOptions, anthropic },
  };
}

beforeEach(() => {
  rootPath = mkdtempSync(join(tmpdir(), "apex-continue-cache-"));
  for (const dir of ["pocs", "findings", "logs"])
    mkdirSync(join(rootPath, dir), { recursive: true });
  unregisterParent = registerInbox(PARENT, new InProcessInbox(() => false));
});

afterEach(() => {
  unregisterParent();
  rmSync(rootPath, { recursive: true, force: true });
});

/** Every command the child's backend runs, the runtime probe's included. */
const commands: string[] = [];
const backends = {
  command: {
    platform: "posix" as const,
    run: (cmd: string) => {
      commands.push(cmd);
      return (async function* () {
        yield { type: "stdout", seq: 0, bytes: "OS: TestOS 1.0" };
        yield { type: "end", exitCode: 0, timedOut: false };
      })();
    },
  },
  // The browser tools read this when they are built; the child never browses.
  browser: {},
} as unknown as ToolBackends;
const probed = () => commands.some((cmd) => cmd.includes("AVAIL"));

const systemFile = () => join(rootPath, "subagents", CHILD, "system.txt");
const systemOf = (request: Request) =>
  request.prompt[0]?.role === "system" ? request.prompt[0].content : undefined;

async function runAndContinue(beforeContinue?: () => void) {
  const spawner = createInProcessSubagentSpawner();
  const parentBus = new AgentEventBus();
  const original: Request[] = [];
  state.model = recording(original, [
    () => command("c1", "printf one"),
    () => text("Mapped /admin."),
  ]);
  await spawner.spawn({
    spec: {
      type: "agent",
      agent: "recon-worker",
      task: "Map the /admin routes.",
      input: { target: "https://example.com" },
    },
    runtime: {
      session: {
        id: PARENT,
        rootPath,
        targets: ["https://example.com"],
        pocsPath: join(rootPath, "pocs"),
        findingsPath: join(rootPath, "findings"),
        logsPath: join(rootPath, "logs"),
        scratchpadPath: rootPath,
      } as SessionInfo,
      model: "claude-haiku-4-5",
      backends,
    },
    parentSessionId: PARENT,
    subagentId: CHILD,
    parentBus,
  });

  beforeContinue?.();
  resetRuntimeFactsCache();
  commands.length = 0;
  const continued: Request[] = [];
  state.model = recording(continued, [() => text("Mapped /api.")]);
  const completed = Promise.withResolvers<AgentEventMap["subagent-complete"]>();
  parentBus.once("subagent-complete", completed.resolve);
  const outcome = await spawner.continue(
    PARENT,
    CHILD,
    {
      id: "msg_next",
      origin: "agent",
      from: { sessionId: PARENT, relation: "parent" },
      text: "Now the /api routes.",
      createdAt: "2026-12-15T00:00:00Z",
    },
    { concurrency: 4 },
  );
  expect(outcome).toEqual({ continued: true, generation: 1 });
  // This text-only child reports completion after its transcript writes drain.
  expect(await completed.promise).toMatchObject({
    subagentId: CHILD,
    status: "completed",
  });
  expect(continued).toHaveLength(1);
  return { last: original.at(-1) as Request, first: continued[0] as Request };
}

it("sends a continued child's first request with the previous run's last request as its byte-identical prefix", async () => {
  const { last, first } = await runAndContinue();
  const shared = last.prompt.length;
  expect(JSON.stringify(first.tools)).toBe(JSON.stringify(last.tools));
  // The system prompt is the first message of both, as first sent and saved beside the child's messages.
  expect(readFileSync(systemFile(), "utf8")).toBe(systemOf(last));
  expect(JSON.stringify(first.prompt.slice(0, shared - 1))).toBe(
    JSON.stringify(last.prompt.slice(0, shared - 1)),
  );
  expect(JSON.stringify(withoutBreakpoint(first.prompt[shared - 1]))).toBe(
    JSON.stringify(withoutBreakpoint(last.prompt[shared - 1])),
  );
  // As for every chat turn: the system prompt, and the newest message.
  expect(breakpointAt(last)).toEqual([0, shared - 1]);
  expect(breakpointAt(first)).toEqual([0, first.prompt.length - 1]);
  expect(JSON.stringify(first.prompt.at(-1))).toContain("Now the /api routes.");
});

it("sends a continued child the system prompt it was first sent, without probing the runtime again", async () => {
  const { first } = await runAndContinue(() =>
    writeFileSync(systemFile(), "The system prompt as first sent."),
  );
  expect(systemOf(first)).toBe("The system prompt as first sent.");
  expect(probed()).toBe(false);
});

it("rebuilds the system prompt for a child saved before it was kept", async () => {
  const { last, first } = await runAndContinue(() => rmSync(systemFile()));
  expect(systemOf(first)).toBe(systemOf(last));
  expect(probed()).toBe(true);
});

it("traces a continued child with the base prompt its first run traced, saved beside its messages", async () => {
  await runAndContinue();
  const inits = readFileSync(
    join(rootPath, "subagents", `${CHILD}.trace.jsonl`),
    "utf8",
  )
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line))
    .filter((record) => record.type === "init");
  expect(inits).toHaveLength(2);
  expect(
    readFileSync(
      join(rootPath, "subagents", CHILD, "trace-system.txt"),
      "utf8",
    ),
  ).toBe(inits[0].systemPrompt);
  expect(inits[1].systemPrompt).toBe(inits[0].systemPrompt);
  expect(inits[1].systemPromptHash).toBe(inits[0].systemPromptHash);
  expect(inits[1].systemPrompt).not.toBe(readFileSync(systemFile(), "utf8"));
});

it("rebuilds the model's prompt, not the saved trace prompt, for a child whose system prompt is missing", async () => {
  const { first } = await runAndContinue(() => {
    rmSync(systemFile());
    writeFileSync(
      join(rootPath, "subagents", CHILD, "trace-system.txt"),
      "STALE-TRACE-PROMPT",
    );
  });
  expect(systemOf(first)).not.toContain("STALE-TRACE-PROMPT");
  expect(probed()).toBe(true);
});
