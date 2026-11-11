/**
 * Context fitting. Tool results are bounded once when they arrive; when
 * history fills, `summarizeConversation` (utils.ts) compacts it, and
 * {@link fitMessagesToContext} clears old results in batches only when
 * summarizing is not possible.
 */

import { join } from "node:path";
import { asSchema, type ModelMessage, type ToolSet } from "ai";
import {
  boundedOutputPreview,
  fitsToolOutputLimits,
  persistToolOutput,
  readReferenceHint,
  TOOL_OUTPUT_MAX_BYTES,
} from "../tools/toolOutput";
import type { AgentHarness } from "./ai";
import {
  beginCompaction,
  type CompactionContext,
  type CompactionLink,
  type CompactionTelemetry,
} from "./compactionTelemetry";

function slicePrefix(text: string, max: number): string {
  let end = Math.min(max, text.length);
  const before = text.charCodeAt(end - 1);
  const after = text.charCodeAt(end);
  if (
    before >= 0xd800 &&
    before <= 0xdbff &&
    after >= 0xdc00 &&
    after <= 0xdfff
  ) {
    end--;
  }
  return text.slice(0, end);
}

/**
 * Truncate `text` so the returned string fits in **at most** `max` chars,
 * and append a marker noting how many were dropped. `label` selects the
 * marker form: omit for the verbose `"…[truncated N chars]"` (used wherever
 * the recipient might benefit from the byte count), pass a label for
 * `"…[<label> truncated]"` when the count would be misleading or noisy.
 *
 * `max` is a strict upper bound — the marker length is reserved INSIDE
 * `max`, not appended outside it. Callers (`MAX_TOOL_INPUT_CHARS`,
 * `MAX_SCHEMA_CHARS`, `MAX_PER_MESSAGE_CHARS`, `SYSTEM_PROMPT_SNIPPET_CHARS`)
 * treat the cap as a hard ceiling on auxiliary-LLM input size; soft caps
 * would silently inflate budgets by ~30 chars per call.
 *
 * Degenerate `max < marker.length` returns just the marker (still useful
 * signal vs. a meaningless ≤30-char head slice).
 */
export function truncateWithMarker(
  text: string,
  max: number,
  label?: string,
): string {
  if (text.length <= max) return text;
  if (label) {
    const marker = `…[${label} truncated]`;
    const sliceLen = Math.max(0, max - marker.length);
    return `${slicePrefix(text, sliceLen)}${marker}`;
  }
  // Marker width depends on the dropped-char count — but the count itself
  // depends on the slice length. Reserve the worst-case width (digits of
  // `text.length`, an upper bound on `dropped`) so the final output is
  // always ≤ `max` regardless of how the count formats.
  const widestMarker = `…[truncated ${text.length} chars]`;
  const sliceLen = Math.max(0, max - widestMarker.length);
  const prefix = slicePrefix(text, sliceLen);
  const dropped = text.length - prefix.length;
  return `${prefix}…[truncated ${dropped} chars]`;
}

// Tool results are bounded once, at a fixed size, and never shrink after the
// model has seen them, so history stays append-only and the prompt cache holds.
// Over budget, old results are cleared in one batch that frees at least this
// share of the budget, and the cleared set is sticky across steps.
const CLEAR_AT_LEAST_FRACTION = 0.25;

// Small budgets bound each result to this share of the history budget instead.
const RESULT_BUDGET_SHARE = 0.25;

/** Small + critical for agent state — never cleared. */
const TASK_TOOL_NAMES = new Set(["create_task", "update_task", "list_tasks"]);

type ToolResultPart = Record<string, unknown> & { type: "tool-result" };

// The notice toolOutputForModel puts first (possibly after a `toolCallId:` line from withToolCallIds); its reference already holds the full output.
const SAVED_OUTPUT_NOTICE =
  /^(?:toolCallId: [^\n]+\n)?Output truncated\. Full output saved as (tool-output:[0-9a-f-]{36})\./;

function isClearable(part: unknown): part is ToolResultPart {
  const p = part as Record<string, unknown>;
  return (
    p.type === "tool-result" &&
    typeof p.toolCallId === "string" &&
    !TASK_TOOL_NAMES.has(String(p.toolName))
  );
}

/**
 * Per-result bound: the tool-output limit, or a quarter of a small history
 * budget. Uses the base safety margin so it never moves within a stream.
 */
export function toolResultMaxBytes(
  opts: Pick<
    FitContextOpts,
    "contextWindow" | "maxOutputTokens" | "overheadTokens" | "tools" | "system"
  >,
): number {
  const budget =
    opts.contextWindow -
    opts.maxOutputTokens -
    (opts.overheadTokens ?? estimateToolsOverheadTokens(opts.tools) + 1_000) -
    10_000 -
    (opts.system ? estimateTokens(opts.system) : 0);
  return Math.min(
    TOOL_OUTPUT_MAX_BYTES,
    Math.max(2_000, Math.floor(budget * RESULT_BUDGET_SHARE) * 4),
  );
}

/**
 * Bound every tool result to `maxBytes` (head and tail kept, the full text
 * saved as a `tool-output:` reference), and replace results in `cleared` with a pointer
 * to their saved output. Deterministic, so the SDK's per-step rebuild of raw
 * history yields the same messages every step. Without `sessionPath` there is
 * nowhere to save output: results are not bounded, and cleared ones are dropped.
 */
export function prepareToolResults(
  messages: ModelMessage[],
  opts: {
    maxBytes: number;
    sessionPath?: string;
    cleared?: ReadonlySet<string>;
    telemetry?: CompactionTelemetry;
  },
): ModelMessage[] {
  const logsPath = opts.sessionPath && join(opts.sessionPath, "logs");
  const { maxBytes } = opts;
  let anyModified = false;
  // ponytail: re-bounds raw history each step; persistToolOutput dedups by digest but re-reads oversized files. Memoize by toolCallId if that shows up in profiles.
  const result = messages.map((msg, messageIndex) => {
    if (!Array.isArray(msg.content)) return msg;
    let msgModified = false;
    const content = (msg.content as unknown[]).map((part, partIndex) => {
      if (!isClearable(part)) return part;
      const text = stringifyToolOutput(part.output ?? part.result);
      const isCleared = opts.cleared?.has(part.toolCallId as string) ?? false;
      // Images stay images; only clearing replaces them.
      const isMedia = (part.output as { type?: string })?.type === "content";
      if (
        !isCleared &&
        (!logsPath || isMedia || fitsToolOutputLimits(text, maxBytes))
      )
        return part;
      const toolName = String(part.toolName);
      if (isCleared && text.startsWith(`[Earlier ${toolName} result cleared`))
        return part;
      let reference = text.match(SAVED_OUTPUT_NOTICE)?.[1];
      // A saved image is only base64 text to read_file, so it is not offered back.
      if (logsPath && !reference && !isMedia) {
        try {
          reference = persistToolOutput(
            logsPath,
            part.toolCallId as string,
            text,
          );
          opts.telemetry?.persisted("written");
        } catch (error) {
          opts.telemetry?.persisted("write_failed");
          throw error;
        }
      }
      const value = isCleared
        ? isMedia
          ? `[Earlier ${toolName} result cleared to free context. It held an image that can no longer be viewed; take a new screenshot if you need to see the screen again.]`
          : `[Earlier ${toolName} result cleared to free context.${reference ? ` Full output saved as ${reference}; read it with read_file or grep if you need it again.` : ""}]`
        : boundedOutputPreview(
            text,
            `[... output truncated: ${Buffer.byteLength(text)} bytes in full. ${readReferenceHint(reference as string)} ...]`,
            maxBytes,
          );
      if (isCleared)
        opts.telemetry?.result(`${messageIndex}:${partIndex}`, () => ({
          method: "clear",
          toolCallId: part.toolCallId as string,
          toolName,
          inputChars: text.length,
          outputChars: value.length,
          originalChars: text.length,
          preservation: !reference
            ? "not_persisted"
            : SAVED_OUTPUT_NOTICE.test(text)
              ? "referenced_unverified"
              : "written",
          ...(reference ? { path: reference } : {}),
        }));
      msgModified = true;
      return { ...part, output: { type: "text" as const, value } };
    });
    if (!msgModified) return msg;
    anyModified = true;
    return { ...msg, content } as ModelMessage;
  });
  // Reference equality lets callers detect "no change".
  return anyModified ? result : messages;
}

/**
 * Pick the oldest results to clear: at least `needTokens`, never the results
 * after the last assistant message (the model has not read those yet).
 */
function selectClearBatch(
  messages: ModelMessage[],
  cleared: ReadonlySet<string>,
  needTokens: number,
): string[] {
  const unseenFrom = messages.findLastIndex((m) => m.role === "assistant");
  const batch: string[] = [];
  let saved = 0;
  for (const msg of messages.slice(0, Math.max(0, unseenFrom))) {
    if (!Array.isArray(msg.content)) continue;
    for (const part of msg.content as unknown[]) {
      if (!isClearable(part) || cleared.has(part.toolCallId as string))
        continue;
      batch.push(part.toolCallId as string);
      // ~60 tokens stay behind as the pointer.
      saved += Math.ceil(toolOutputChars(part.output ?? part.result) / 4) - 60;
      if (saved >= needTokens) return batch;
    }
  }
  return batch;
}

// Request-size ceilings (Bedrock: 20 MB) are separate from the token window,
// so images kept in history have their own byte budget.
const MEDIA_BYTES_BUDGET = 8 * 1024 * 1024;

function mediaBytes(part: unknown): number {
  const output = (part as { output?: { type?: string; value?: unknown } })
    .output;
  if (output?.type !== "content" || !Array.isArray(output.value)) return 0;
  return output.value.reduce(
    (bytes: number, item: { type?: string; data?: unknown }) =>
      bytes +
      (MEDIA_PART_TYPES.has(item?.type as string) &&
      typeof item.data === "string"
        ? item.data.length
        : 0),
    0,
  );
}

/**
 * Over the image byte budget, pick the oldest read results that carry images
 * until what is left is under half the budget, so clears come in batches.
 */
function selectMediaBatch(
  messages: ModelMessage[],
  cleared: ReadonlySet<string>,
): string[] {
  const unseenFrom = messages.findLastIndex((m) => m.role === "assistant");
  const parts = messages.flatMap((message, index) =>
    Array.isArray(message.content)
      ? (message.content as unknown[])
          .filter(
            (part) =>
              isClearable(part) && !cleared.has(part.toolCallId as string),
          )
          .map((part) => ({ part, read: index < unseenFrom }))
      : [],
  );
  let total = parts.reduce((bytes, { part }) => bytes + mediaBytes(part), 0);
  if (total <= MEDIA_BYTES_BUDGET) return [];
  const batch: string[] = [];
  for (const { part, read } of parts) {
    const bytes = mediaBytes(part);
    if (!read || bytes === 0) continue;
    batch.push((part as ToolResultPart).toolCallId as string);
    total -= bytes;
    if (total <= MEDIA_BYTES_BUDGET / 2) break;
  }
  return batch;
}

/**
 * Pull the latest task summary from a `list_tasks` tool result so it can
 * survive summarization.
 */
export function extractTaskSummaryFromMessages(
  messages: ModelMessage[],
): string | null {
  for (let i = messages.length - 1; i >= 0; i--) {
    const msg = messages[i]!;
    if (!Array.isArray(msg.content)) continue;

    for (const part of msg.content as unknown[]) {
      const p = part as Record<string, unknown>;
      if (p.type !== "tool-result" || p.toolName !== "list_tasks") continue;

      const text = stringifyToolOutput(p.output ?? p.result);
      if (!text.includes('"summary"')) continue;

      try {
        const parsed = JSON.parse(text) as {
          summary?: {
            total: number;
            completed: number;
            failed: number;
            pending: number;
            in_progress: number;
          };
        };
        if (parsed.summary) {
          const s = parsed.summary;
          return `Tasks: ${s.total} total (${s.completed} completed, ${s.failed} failed, ${s.pending} pending, ${s.in_progress} in progress)`;
        }
      } catch {
        // Not valid JSON
      }
    }
  }

  return null;
}

// Token estimation + budget-driven fitting

// Providers bill an image by its pixels, not its base64 size: about 1.6K
// tokens for a screenshot. ponytail: files are counted the same; size them if PDFs show up in results.
const MEDIA_PART_CHARS = 1_600 * 4;
const MEDIA_PART_TYPES = new Set([
  "image",
  "file",
  "media",
  "image-data",
  "image-url",
  "file-data",
  "file-url",
]);

function partChars(part: unknown): number {
  return MEDIA_PART_TYPES.has((part as { type?: string })?.type as string)
    ? MEDIA_PART_CHARS
    : JSON.stringify(part).length;
}

function toolOutputChars(output: unknown): number {
  const o = output as { type?: string; value?: unknown };
  if (o?.type !== "content" || !Array.isArray(o.value))
    return stringifyToolOutput(output).length;
  return o.value.reduce(
    (chars: number, item: { type?: string; text?: unknown }) =>
      chars +
      (item?.type === "text" && typeof item.text === "string"
        ? item.text.length
        : partChars(item)),
    0,
  );
}

/** Conservative ~4 chars/token; `safetyMarginTokens` absorbs drift. */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

/**
 * Tool schemas are the dominant per-request overhead for tool-heavy agents
 * (15–25K tokens in production traces), not a small constant. Estimating
 * directly from the actual `ToolSet` keeps the budget honest.
 *
 * Memoized by `ToolSet` reference: schemas are immutable once registered,
 * and this runs on every `streamResponse` call (proactive fit + reactive
 * recovery), so re-stringifying every schema each time is pure waste.
 */
const toolsOverheadCache = new WeakMap<ToolSet, number>();
export function estimateToolsOverheadTokens(tools?: ToolSet): number {
  if (!tools) return 0;
  const cached = toolsOverheadCache.get(tools);
  if (cached !== undefined) return cached;
  let chars = 0;
  for (const [name, tool] of Object.entries(tools)) {
    chars += name.length;
    const t = tool as Record<string, unknown>;
    if (typeof t.description === "string") chars += t.description.length;
    if (t.inputSchema) {
      try {
        const schema = asSchema(tool.inputSchema).jsonSchema;
        if ("then" in schema) throw new Error("Schema is asynchronous");
        chars += JSON.stringify(schema).length;
      } catch {
        // Cyclic / non-serialisable — never zero.
        chars += 500;
      }
    }
  }
  const tokens = Math.ceil(chars / 4);
  toolsOverheadCache.set(tools, tokens);
  return tokens;
}

/** Walks parts directly to avoid `JSON.stringify` on a large history. */
export function estimateMessageTokens(messages: ModelMessage[]): number {
  let chars = 0;
  for (const msg of messages) {
    chars += 8;
    if (typeof msg.content === "string") {
      chars += msg.content.length;
      continue;
    }
    if (!Array.isArray(msg.content)) continue;
    for (const part of msg.content as Array<Record<string, unknown>>) {
      const t = part.type;
      if (t === "text" && typeof part.text === "string") {
        chars += part.text.length;
      } else if (t === "tool-call") {
        const input = part.input;
        chars +=
          typeof input === "string"
            ? input.length
            : JSON.stringify(input ?? "").length;
        if (typeof part.toolName === "string") chars += part.toolName.length;
      } else if (t === "tool-result") {
        chars += toolOutputChars(part.output ?? part.result);
        if (typeof part.toolName === "string") chars += part.toolName.length;
      } else {
        chars += partChars(part);
      }
    }
  }
  return Math.ceil(chars / 4);
}

/** A tool result cleared to free context, and the text the model was sent instead. */
export interface ClearedToolResult {
  toolCallId: string;
  value: string;
}

/** The replacement text of each newly cleared id, as `messages` now carries it. */
function clearedValues(
  messages: ModelMessage[],
  ids: readonly string[],
): ClearedToolResult[] {
  const wanted = new Set(ids);
  return messages.flatMap((message) =>
    Array.isArray(message.content)
      ? (message.content as unknown[]).flatMap((part) => {
          if (!isClearable(part)) return [];
          const toolCallId = part.toolCallId as string;
          const output = part.output as { type?: string; value?: unknown };
          return wanted.has(toolCallId) &&
            output?.type === "text" &&
            typeof output.value === "string"
            ? [{ toolCallId, value: output.value }]
            : [];
        })
      : [],
  );
}

export interface FitContextResult {
  messages: ModelMessage[];
  /** Token estimate of `messages` (excludes system + overhead). */
  estimatedInputTokens: number;
  /** Reference inequality vs. input. */
  modified: boolean;
  /** `false` ⇒ caller must escalate to summarization. */
  fitsBudget: boolean;
  compaction?: CompactionLink;
}

export interface FitContextOpts {
  /** Preserve consumed items; overflow must take an explicit compaction boundary. */
  preserveHistory?: boolean;
  contextWindow: number;
  /** Tokens reserved for the model's response (`max_tokens`). */
  maxOutputTokens: number;
  /** Counted toward input; never compacted here. */
  system?: string;
  /** Used to size tool-schema overhead. Pass `tools` OR `overheadTokens`. */
  tools?: ToolSet;
  /** Explicit override; otherwise derived from `tools` + 1K fmt allowance. */
  overheadTokens?: number;
  /** Absorbs chars/4 drift; default 10_000. */
  safetyMarginTokens?: number;
  /** Required to bound results; cleared results are saved under it too. */
  sessionPath?: string;
  /** Tool call ids already cleared; a new batch is added in place. Pass the same set every step. */
  clearedToolResults?: Set<string>;
  /** Told each newly cleared result and the text that replaces it, so a resumed run can replay the same decision. */
  onCleared?: (cleared: ClearedToolResult[]) => void;
  /** Per-result bound; defaults to {@link toolResultMaxBytes} of these options. */
  resultMaxBytes?: number;
  telemetry?: CompactionContext;
}

/**
 * Bound tool results, and when history is still over budget clear one batch
 * of the oldest results. Returns `fitsBudget: false` when the caller must
 * summarize.
 */
export function fitMessagesToContext(
  messages: ModelMessage[],
  opts: FitContextOpts,
): FitContextResult {
  const overhead =
    opts.overheadTokens ?? estimateToolsOverheadTokens(opts.tools) + 1_000;
  const safety = opts.safetyMarginTokens ?? 10_000;
  const systemTokens = opts.system ? estimateTokens(opts.system) : 0;
  const messagesBudget =
    opts.contextWindow -
    opts.maxOutputTokens -
    overhead -
    safety -
    systemTokens;
  const cleared = opts.clearedToolResults ?? new Set<string>();
  const maxBytes = opts.resultMaxBytes ?? toolResultMaxBytes(opts);
  let current = prepareToolResults(messages, {
    maxBytes,
    sessionPath: opts.sessionPath,
    cleared,
  });
  const mediaBatch = selectMediaBatch(current, cleared);
  if (mediaBatch.length > 0) {
    for (const id of mediaBatch) cleared.add(id);
    current = prepareToolResults(messages, {
      maxBytes,
      sessionPath: opts.sessionPath,
      cleared,
    });
    opts.onCleared?.(clearedValues(current, mediaBatch));
  }
  let estimate = estimateMessageTokens(current);
  if (messagesBudget > 0 && estimate <= messagesBudget) {
    return {
      messages: current,
      estimatedInputTokens: estimate,
      modified: current !== messages,
      fitsBudget: true,
    };
  }

  const telemetry = beginCompaction("fit", opts.telemetry);
  telemetry?.capture("before", () => ({ messages, system: opts.system }));
  telemetry?.measure("before", () => estimate, messages.length);
  telemetry?.attributes({
    "apex.compaction.context_window": opts.contextWindow,
    "apex.compaction.reserved_output_tokens": opts.maxOutputTokens,
    "apex.compaction.overhead_tokens": overhead,
    "apex.compaction.safety_margin_tokens": safety,
    "apex.compaction.system_tokens": systemTokens,
    "apex.compaction.message_budget_tokens": messagesBudget,
    "apex.compaction.truncation_enabled": Boolean(opts.sessionPath),
  });

  const finish = (fitsBudget: boolean): FitContextResult => {
    telemetry?.capture("after", () => ({
      messages: current,
      system: opts.system,
    }));
    telemetry?.measure("after", () => estimate, current.length);
    telemetry?.finish(fitsBudget ? "completed" : "insufficient_reduction", {
      "apex.compaction.fits_budget": fitsBudget,
      "apex.compaction.modified": current !== messages,
    });
    return {
      messages: current,
      estimatedInputTokens: estimate,
      modified: current !== messages,
      fitsBudget,
      ...(telemetry ? { compaction: telemetry.link } : {}),
    };
  };

  if (messagesBudget <= 0 || opts.preserveHistory) return finish(false);

  try {
    const need = Math.max(
      estimate - messagesBudget,
      Math.ceil(messagesBudget * CLEAR_AT_LEAST_FRACTION),
    );
    const batch = selectClearBatch(current, cleared, need);
    if (batch.length === 0) return finish(false);
    for (const id of batch) cleared.add(id);
    current = prepareToolResults(messages, {
      maxBytes,
      sessionPath: opts.sessionPath,
      cleared,
      telemetry,
    });
    opts.onCleared?.(clearedValues(current, batch));
    const before = estimate;
    estimate = estimateMessageTokens(current);
    telemetry?.layer({
      method: "clear",
      threshold: need,
      tokensBefore: before,
      tokensAfter: estimate,
    });
    return finish(estimate <= messagesBudget);
  } catch (error) {
    telemetry?.fail(error);
    throw error;
  }
}

function stringifyToolOutput(output: unknown): string {
  if (output == null) return "";
  if (typeof output === "string") return output;
  if (
    typeof output === "object" &&
    "value" in (output as Record<string, unknown>)
  ) {
    const val = (output as { value: unknown }).value;
    return typeof val === "string" ? val : JSON.stringify(val);
  }
  return JSON.stringify(output);
}

/**
 * The step the model has not answered yet, so a compaction replays its results
 * instead of summarizing them. Skipped when it is most of the history.
 */
function splitUnreadStep(
  messages: ModelMessage[],
): ReturnType<typeof splitPendingApprovals> {
  const start = messages.findLastIndex(
    (message) => message.role === "assistant",
  );
  // Notices (user messages) may follow the results; they are replayed with them.
  const pinned = messages
    .slice(start + 1)
    .some((message) => message.role === "tool")
    ? messages.slice(start)
    : [];
  if (
    pinned.length === 0 ||
    estimateMessageTokens(pinned) > estimateMessageTokens(messages) / 2
  )
    return { head: messages, pinned: [], pinnedToolCallIds: [] };
  return {
    head: messages.slice(0, start),
    pinned,
    pinnedToolCallIds: pinned.flatMap((message) =>
      typeof message.content === "string"
        ? []
        : message.content.flatMap((part) =>
            part.type === "tool-call" ? [part.toolCallId] : [],
          ),
    ),
  };
}

/** Keep unsent user corrections after the tool results they were waiting on. */
export function orderResolvedToolMessages(
  messages: ModelMessage[],
): ModelMessage[] {
  const resolved = new Set(
    messages.flatMap((message) =>
      message.role === "tool"
        ? message.content.flatMap((part) =>
            part.type === "tool-result" ? [part.toolCallId] : [],
          )
        : [],
    ),
  );
  const pending = new Set<string>();
  const deferred: ModelMessage[] = [];
  const ordered: ModelMessage[] = [];
  for (const message of messages) {
    if (message.role === "assistant" && Array.isArray(message.content)) {
      for (const part of message.content) {
        if (
          part.type === "tool-call" &&
          !part.providerExecuted &&
          resolved.has(part.toolCallId)
        )
          pending.add(part.toolCallId);
      }
    }
    if (message.role === "user" && pending.size > 0) {
      deferred.push(message);
      continue;
    }
    ordered.push(message);
    if (message.role === "tool") {
      for (const part of message.content) {
        if (part.type === "tool-result") pending.delete(part.toolCallId);
      }
    }
    if (pending.size === 0) ordered.push(...deferred.splice(0));
  }
  return [...ordered, ...deferred];
}

/**
 * Tail the SDK needs to replay pending approvals: unresolved responses in the
 * last message, plus their requests, tool calls and everything after them.
 * Without pending approvals, the unread step.
 */
export function splitPendingApprovals(messages: ModelMessage[]): {
  head: ModelMessage[];
  pinned: ModelMessage[];
  pinnedToolCallIds: string[];
} {
  const last = messages.at(-1);
  if (last?.role !== "tool") return splitUnreadStep(messages);
  const resolved = new Set<string>();
  const callIdByApprovalId = new Map<string, string>();
  for (const message of messages) {
    if (typeof message.content === "string") continue;
    for (const part of message.content) {
      if (part.type === "tool-result") resolved.add(part.toolCallId);
      if (part.type === "tool-approval-request")
        callIdByApprovalId.set(part.approvalId, part.toolCallId);
    }
  }
  const pendingCallIds = new Set<string>();
  const pendingApprovalIds = new Set<string>();
  for (const part of last.content) {
    if (part.type !== "tool-approval-response") continue;
    const toolCallId = callIdByApprovalId.get(part.approvalId);
    if (toolCallId === undefined || resolved.has(toolCallId)) continue;
    pendingCallIds.add(toolCallId);
    pendingApprovalIds.add(part.approvalId);
  }
  if (pendingCallIds.size === 0) return splitUnreadStep(messages);
  const start = messages.findIndex(
    (message) =>
      message.role === "assistant" &&
      typeof message.content !== "string" &&
      message.content.some(
        (part) =>
          (part.type === "tool-call" && pendingCallIds.has(part.toolCallId)) ||
          (part.type === "tool-approval-request" &&
            pendingApprovalIds.has(part.approvalId)),
      ),
  );
  return {
    head: messages.slice(0, start),
    pinned: messages.slice(start),
    pinnedToolCallIds: [...pendingCallIds],
  };
}

/** What a compacted resume replays verbatim: the pending approvals and the latest user message. */
export function splitResumeTail(
  messages: ModelMessage[],
): ReturnType<typeof splitPendingApprovals> & { latestUser?: ModelMessage } {
  const split = splitPendingApprovals(messages);
  const isUserRequest = (message: ModelMessage) =>
    message.role === "user" &&
    message.providerOptions?.apex?.backgroundNotification !== true &&
    message.providerOptions?.apex?.toolDiagnostic !== true &&
    message.providerOptions?.apex?.goalContinuation !== true;
  if (split.pinned.some(isUserRequest)) return split;
  const latestUserIndex = split.head.findLastIndex(isUserRequest);
  const latestUser = split.head[latestUserIndex];
  // Only the active scheduled instruction survives alongside the operator's request.
  const goalIndex = messages.findLastIndex(
    (message) =>
      message.role === "user" &&
      message.providerOptions?.apex?.goalContinuation === true,
  );
  if (goalIndex > latestUserIndex && goalIndex < split.head.length) {
    split.pinned = [split.head[goalIndex], ...split.pinned];
    split.head = split.head.filter((_, index) => index !== goalIndex);
  }
  return latestUser ? { ...split, latestUser } : split;
}

/** What a compaction replays after the summary: pending approvals, and under the general harness the latest user message too. */
export function splitResumeHistory(
  messages: ModelMessage[],
  harness?: AgentHarness,
): ReturnType<typeof splitResumeTail> {
  return harness === "general"
    ? splitResumeTail(messages)
    : splitPendingApprovals(messages);
}
