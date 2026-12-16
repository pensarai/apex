import { setTimeout } from "node:timers/promises";
import { parseArgs, stripVTControlCharacters } from "node:util";
import { z } from "zod";
import { apiRequest } from "../core/api/apiClient";
import { markCommandFailed } from "./command-exit";

const help = `Usage:
  pensar chat "<message>" [--json] [--interval <seconds>]
  pensar chat --session <id> ["<message>"] [--json] [--interval <seconds>]
  pensar chat --list [--json]

Talk to the Pensar agent in your workspace chat. A message starts a new chat,
or continues one with --session, and waits for the reply. --session without a
message prints the recent transcript; --list lists your chats.

The agent has the same tools and approvals as chat in Console: calls that need
approval wait until you decide them in Console. Run 'pensar login' with your
Console user account first.`;

const DEFAULT_INTERVAL_SECONDS = 2;
const MAX_WAIT_MS = 15 * 60 * 1000;
const TERMINAL_TURN = new Set([
  "completed",
  "failed",
  "dispatch_failed",
  "cancelled",
]);

const session = z.object({
  sessionId: z.string(),
  title: z.string().nullable(),
  status: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
const sessions = z.array(session);
const transcript = session.extend({
  turn: z.object({ jobId: z.string(), status: z.string() }).nullable(),
  failure: z.string().nullable(),
  pendingApprovals: z.array(
    z.object({ toolCallId: z.string(), toolName: z.string() }),
  ),
  messages: z.array(
    z.object({
      id: z.string(),
      role: z.enum(["user", "assistant"]),
      sequence: z.int(),
      text: z.string(),
      createdAt: z.string(),
    }),
  ),
});

const started = z.object({ messageId: z.string(), jobId: z.string() });
const created = started.extend({ sessionId: z.string() });

type Transcript = z.infer<typeof transcript>;

async function request<T>(
  method: "GET" | "POST",
  path: string,
  schema: z.ZodType<T>,
  body?: unknown,
): Promise<T> {
  const result = schema.safeParse(await apiRequest(method, path, body));
  if (!result.success) {
    throw new Error(
      `Unexpected Console response from ${method} ${path}:\n${z.prettifyError(result.error)}`,
    );
  }
  return result.data;
}

const read = <T>(path: string, schema: z.ZodType<T>) =>
  request("GET", path, schema);

const chatPath = (id: string) => `/chat/sessions/${encodeURIComponent(id)}`;

function parseInterval(value: string | undefined): number {
  const seconds = Number(value ?? DEFAULT_INTERVAL_SECONDS);
  if (!Number.isFinite(seconds) || seconds < 0.1 || seconds > 60) {
    throw new Error("--interval must be between 0.1 and 60 seconds");
  }
  return seconds * 1000;
}

function printOutcome(chat: Transcript) {
  if (chat.failure)
    console.log(stripVTControlCharacters(`Turn failed: ${chat.failure}`));
  if (chat.pendingApprovals.length > 0) {
    console.log("Pending approvals must be decided in Console:");
    for (const { toolName, toolCallId } of chat.pendingApprovals) {
      console.log(stripVTControlCharacters(`  ${toolName} (${toolCallId})`));
    }
  }
}

async function sendAndWait(
  sessionId: string | undefined,
  message: string,
  intervalMs: number,
  json: boolean,
) {
  const turn = sessionId
    ? {
        sessionId,
        ...(await request("POST", `${chatPath(sessionId)}/messages`, started, {
          message,
        })),
      }
    : await request("POST", "/chat/sessions", created, { message });
  if (!json) console.log(`Session: ${turn.sessionId}`);

  const deadline = Date.now() + MAX_WAIT_MS;
  let after: number | undefined;
  let chat: Transcript;
  for (;;) {
    const query = new URLSearchParams({ jobId: turn.jobId });
    if (after !== undefined) query.set("after", String(after));
    chat = await read(`${chatPath(turn.sessionId)}?${query}`, transcript);
    if (after === undefined) {
      const own = chat.messages.find((m) => m.id === turn.messageId);
      if (own) after = own.sequence;
    }
    const done =
      TERMINAL_TURN.has(chat.turn?.status ?? "") ||
      chat.pendingApprovals.length > 0;
    if (done || Date.now() >= deadline) break;
    await setTimeout(intervalMs);
  }

  const reply =
    after === undefined
      ? []
      : chat.messages.filter(
          (m) => m.role === "assistant" && m.sequence > (after ?? 0),
        );
  const status = chat.turn?.status;
  const unsuccessful =
    status === "failed" ||
    status === "dispatch_failed" ||
    status === "cancelled";
  if (unsuccessful) markCommandFailed();
  if (json) return console.log(JSON.stringify(chat, null, 2));
  for (const m of reply) console.log(stripVTControlCharacters(m.text));
  if (unsuccessful && !chat.failure) {
    console.log(
      `Turn ended with status ${status}; Console did not provide a reason.`,
    );
  }
  printOutcome(chat);
  if (
    !TERMINAL_TURN.has(chat.turn?.status ?? "") &&
    chat.pendingApprovals.length === 0
  ) {
    console.log(
      `Still running; read it later with: pensar chat --session ${turn.sessionId}`,
    );
  }
  console.log(`Continue: pensar chat --session ${turn.sessionId} "<message>"`);
}

export async function runChatCommand(args: string[]) {
  try {
    const { values, positionals } = parseArgs({
      args,
      allowPositionals: true,
      options: {
        interval: { type: "string" },
        help: { type: "boolean", short: "h" },
        json: { type: "boolean" },
        list: { type: "boolean" },
        session: { type: "string" },
      },
    });
    if (values.help || args.length === 0) return console.log(help);
    const id = values.session?.trim();
    const message = positionals.join(" ").trim();
    if (positionals.length > 0 && !message) {
      throw new Error("Chat message must not be empty.");
    }
    if (values.list && (id !== undefined || message)) {
      throw new Error("Choose either --list or --session <id>.");
    }
    if (values.session !== undefined && !id) {
      throw new Error("Missing --session <id>.");
    }
    if (values.interval !== undefined && !message) {
      throw new Error("--interval requires a message");
    }

    if (message) {
      return await sendAndWait(
        id,
        message,
        parseInterval(values.interval),
        values.json ?? false,
      );
    }
    if (!values.list && !id) {
      throw new Error("Choose either --list or --session <id>.");
    }

    if (values.list) {
      const list = await read("/chat/sessions", sessions);
      if (values.json) return console.log(JSON.stringify(list, null, 2));
      if (list.length === 0) return console.log("No workspace chats.");
      for (const chat of list) {
        console.log(
          stripVTControlCharacters(
            `${chat.sessionId}  ${chat.title ?? "Untitled"}  [${chat.status}]`,
          ),
        );
      }
      return;
    }

    if (!id) throw new Error("Missing --session <id>.");
    const chat = await read(chatPath(id), transcript);
    if (values.json) return console.log(JSON.stringify(chat, null, 2));
    console.log(
      stripVTControlCharacters(
        `Session: ${chat.sessionId} [${chat.turn?.status ?? chat.status}]`,
      ),
    );
    for (const message of chat.messages) {
      console.log(stripVTControlCharacters(`${message.role}: ${message.text}`));
    }
    printOutcome(chat);
  } catch (error) {
    console.error(
      stripVTControlCharacters(
        `Error: ${error instanceof Error ? error.message : String(error)}`,
      ),
    );
    markCommandFailed();
  }
}
