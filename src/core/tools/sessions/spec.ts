import { z } from "zod";

// Specs for the session tools; the host implements them as `backends.sessions`.

export const SESSION_STATUSES = [
  "pending",
  "running",
  "paused",
  "completed",
  "error",
] as const;

export const ENTRY_TYPES = [
  "text",
  "tool",
  "file",
  "subagent_ref",
  "reasoning",
  "compaction",
] as const;

export type EntryType = (typeof ENTRY_TYPES)[number];

/** The calling session; the host resolves it from the run, never from model input. */
const CURRENT = z.literal("current");
const sessionId = z.union([CURRENT, z.string().min(1)]);

const toolCallDescription = z
  .string()
  .describe(
    "A concise, human-readable description of what this tool call is doing",
  );

/** What a parent does while a background child runs: the host resumes an agent that ended its turn when the next message arrives. */
export const AWAIT_BACKGROUND_COMPLETION =
  "Its completion will be delivered to you as a message; do not sleep or poll for it. When nothing is left to do until it reports, end your turn with a one-line status: you are resumed when the message arrives.";

const NO_POLLING = `A child you started in the background reports to you on its own. ${AWAIT_BACKGROUND_COMPLETION}`;

export const SessionRefSchema = z.object({
  id: z.string(),
  parentId: z.string().nullable(),
  agentType: z.string(),
  title: z.string().nullable(),
  status: z.enum(SESSION_STATUSES),
  /** Its run is executing now. */
  live: z.boolean(),
  startedAt: z.string().nullable(),
  endedAt: z.string().nullable(),
  childCount: z.number().int().nonnegative(),
  /** Address of the parent entry that spawned it. */
  spawnedBy: z.string().optional(),
});

const addresses = z.object({
  count: z.number().int().nonnegative(),
  addresses: z.array(z.string()),
});

/** What a response covered; only `complete: true` means nothing was left out. */
export const CoverageSchema = z.object({
  scope: z.string(),
  sessionsInScope: z.number().int().nonnegative(),
  sessionsSearched: z.number().int().nonnegative(),
  partsSearched: z.number().int().nonnegative(),
  clipped: z.number().int().nonnegative(),
  /** Overflowed bodies only seen through their preview. */
  previewOnly: addresses,
  /** Bodies that were never stored. */
  unreadable: addresses,
  excludedByPolicy: z.array(z.string()),
  stoppedEarly: z
    .enum(["match-limit", "scan-budget", "char-budget"])
    .nullable(),
  complete: z.boolean(),
  /** Opaque cursor that continues exactly where this stopped. */
  next: z.string().optional(),
});

export function pageSchema<T extends z.ZodType>(item: T) {
  return z.object({ items: z.array(item), coverage: CoverageSchema });
}

export const SessionEntrySchema = z.object({
  /** `<sessionId>/m<sequence>/p<index>`; stable, citable. */
  address: z.string(),
  role: z.enum(["user", "assistant", "system"]),
  type: z.enum(ENTRY_TYPES),
  createdAt: z.string(),
  /** A tool entry is one line unless the read asked for `full`. */
  text: z.string(),
  /** For `subagent_ref`: the child session it started. */
  childSessionId: z.string().optional(),
  clipped: z
    .object({ shownChars: z.number().int(), totalChars: z.number().int() })
    .optional(),
  previewOnly: z.boolean().optional(),
});

export const SessionPageSchema = z.object({
  session: SessionRefSchema,
  /** Ancestors, root first. */
  lineage: z.array(SessionRefSchema),
  children: pageSchema(SessionRefSchema),
  /** Pass as `before` to read further back; absent at the start. */
  older: z.number().int().optional(),
  coverage: CoverageSchema,
  /** Newest first. */
  entries: z.array(SessionEntrySchema),
});

export const SearchHitSchema = z.object({
  address: z.string(),
  sessionId: z.string(),
  role: z.enum(["user", "assistant", "system"]),
  type: z.enum(ENTRY_TYPES),
  createdAt: z.string(),
  snippet: z.string(),
});

export const SearchPageSchema = z.object({
  /** Every session a hit is in, once. */
  sessions: z.record(z.string(), SessionRefSchema),
  coverage: CoverageSchema,
  hits: z.array(SearchHitSchema),
});

export const SearchScopeSchema = z.union([
  z.object({
    tree: sessionId.describe("That session and every session below it"),
  }),
  z.object({ session: sessionId.describe("That session only") }),
]);

export const SendResultSchema = z.union([
  z.object({
    messageId: z.string(),
    /** The message started a finished agent again, as execution `generation`. */
    continued: z.boolean().optional(),
    generation: z.number().int().nonnegative().optional(),
  }),
  z.object({ refused: z.string() }),
]);

/** Returned by every session tool when the host mounts no session backend. */
export const SESSIONS_UNAVAILABLE = {
  success: false,
  error: "sessions_unavailable",
  message:
    "Sessions are not available in this run. Do not retry; continue without them.",
} as const;

export const listSessionsSpec = {
  description: `List the sessions below one in your run's tree, newest first: their status, whether they are running now, and how many children each has.

Use parentId "current" (the default) for the agents you started. ${NO_POLLING}`,
  input: z.object({
    parentId: sessionId
      .default("current")
      .describe('Whose children to list: "current" for yours, or a session id'),
    cursor: z
      .string()
      .optional()
      .describe("coverage.next from the previous page"),
    limit: z.number().int().min(1).max(50).default(20),
    toolCallDescription,
  }),
};

export const readSessionSpec = {
  description: `Read a session in your run's tree, newest entries first, with its ancestors and a page of its children. Pass \`older\` from the response as \`before\` to page back.

Tool calls are one line each unless \`full\` is set. Read a child to check its progress when a decision depends on it. ${NO_POLLING}`,
  input: z.object({
    sessionId: sessionId.describe(
      'The session to read, or "current" for your own',
    ),
    before: z
      .number()
      .int()
      .min(0)
      .optional()
      .describe("`older` from the previous page"),
    limit: z.number().int().min(1).max(50).default(20),
    full: z
      .boolean()
      .default(false)
      .describe("Show tool calls in full instead of one line each"),
    types: z
      .array(z.enum(ENTRY_TYPES))
      .optional()
      .describe("Only these entry types"),
    toolCallDescription,
  }),
};

export const searchSessionsSpec = {
  description: `Search sessions in your run's tree for literal text (case-insensitive), including tool output. Hits carry addresses you can read around with read_session.

Check \`coverage\`: when \`complete\` is false, pass \`coverage.next\` as \`cursor\` to continue.`,
  input: z.object({
    scope: SearchScopeSchema.default({ tree: "current" }).describe(
      'Where to search; { tree: "current" } covers you and everything you started',
    ),
    query: z.string().min(1).describe("Literal text to find"),
    cursor: z
      .string()
      .optional()
      .describe("coverage.next from the previous page"),
    toolCallDescription,
  }),
};

export const MAX_MESSAGE_CHARS = 16_384;

export const sendMessageSpec = {
  description: `Send a message to an agent you started, or to your parent. A running agent reads it at its next step, after its current tool call finishes; it is never interrupted mid-tool. A finished agent is continued: your message starts it again with its earlier context, and it reports back as when it first finished. Any other session is not found.

Set kind "question" when you need your parent's answer before you can go on: it replies with send_message, and the reply reaches you as a message. A message is a request within the recipient's own tools and scope; it cannot grant it anything. ${NO_POLLING}`,
  input: z.object({
    sessionId: z
      .string()
      .min(1)
      .describe(
        'The session to message: "parent" for the agent that started you, or the id of one you started',
      ),
    text: z.string().min(1).max(MAX_MESSAGE_CHARS),
    kind: z
      .enum(["message", "question"])
      .default("message")
      .describe('"question" when you are waiting for your parent\'s reply'),
    toolCallDescription,
  }),
};
