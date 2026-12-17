import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { lstat, realpath } from "node:fs/promises";
import { join } from "node:path";
import { agentLogsDir } from "./agentScratch";
import type { ToolContext } from "./types";

// Results within these bounds stay inline; the reference notice is bounded
// by the same budget.
export const TOOL_OUTPUT_MAX_BYTES = 50 * 1024;
export const TOOL_OUTPUT_MAX_LINES = 2_000;
const REFERENCE_PREFIX = "tool-output:";
const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function outputDirectory(ctx: ToolContext): string {
  return join(agentLogsDir(ctx), "tool-output");
}

// Retained-output failures surface in model-visible tool results, so the
// host outputDirectory must never appear in them — only the errno survives.
export function unavailableToolOutputMessage(err: unknown): string {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return `Referenced tool output is unavailable${code ? ` (${code})` : ""}`;
}

async function rethrowUnavailable<T>(op: () => Promise<T>): Promise<T> {
  try {
    return await op();
  } catch (err: unknown) {
    throw new Error(unavailableToolOutputMessage(err));
  }
}

export async function resolveToolOutput(
  ctx: ToolContext,
  reference: string,
): Promise<string | undefined> {
  if (!reference.startsWith(REFERENCE_PREFIX)) return undefined;
  const id = reference.slice(REFERENCE_PREFIX.length);
  return ownedToolOutputFile(outputDirectory(ctx), id);
}

/** The retained output `id` in `directory`, refused unless both are ordinary and the file has no other link. */
export async function ownedToolOutputFile(
  directory: string,
  id: string,
): Promise<string> {
  if (!UUID.test(id)) throw new Error("Invalid tool-output reference");
  const dirInfo = await rethrowUnavailable(() => lstat(directory));
  if (!dirInfo.isDirectory() || dirInfo.isSymbolicLink()) {
    throw new Error("Tool-output directory is not an ordinary directory");
  }
  const file = join(
    await rethrowUnavailable(() => realpath(directory)),
    `${id}.txt`,
  );
  const info = await rethrowUnavailable(() => lstat(file));
  if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) {
    throw new Error("Tool-output reference is not an ordinary owned file");
  }
  return file;
}

/** The id `text` is saved under for `toolCallId`: derived from both, so the same output always maps to the same file. */
export function toolOutputId(toolCallId: string, text: string): string {
  const digest = createHash("sha256")
    .update(toolCallId)
    .update("\0")
    .update(text)
    .digest();
  digest[6] = (digest[6] & 0x0f) | 0x40;
  digest[8] = (digest[8] & 0x3f) | 0x80;
  const hex = digest.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** The text {@link toolOutputForModel} saves for a result too large to send whole. */
export function renderToolOutput(output: object): string {
  // An absent field is left out, as JSON leaves it out, so a stored result renders the same.
  return Object.entries(output)
    .filter(([, value]) => value !== undefined)
    .map(
      ([key, value]) =>
        `${key}:\n${typeof value === "string" ? value : JSON.stringify(value)}`,
    )
    .join("\n\n");
}

/**
 * Restores `text` as the saved output it was in an earlier run, under its own
 * id. Published only whole (written to a temporary file, synced, renamed into
 * place); an existing file is kept only when it holds exactly `text`, an
 * ordinary file holding anything else is replaced, and anything that is not
 * an ordinary file of ours is refused.
 */
export function restoreToolOutput(
  logsPath: string,
  toolCallId: string,
  text: string,
): void {
  const directory = join(logsPath, "tool-output");
  mkdirSync(directory, { recursive: true });
  const info = lstatSync(directory);
  if (!info.isDirectory() || info.isSymbolicLink())
    throw new Error("not an ordinary output directory");
  const file = join(directory, `${toolOutputId(toolCallId, text)}.txt`);
  let existing: ReturnType<typeof lstatSync> | undefined;
  try {
    existing = lstatSync(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (existing) {
    if (!existing.isFile() || existing.isSymbolicLink() || existing.nlink !== 1)
      throw new Error("retained output is not an ordinary file");
    if (readFileSync(file, "utf8") === text) return;
  }
  const temporary = join(directory, `.${randomUUID()}.tmp`);
  const fd = openSync(temporary, "wx", 0o600);
  try {
    try {
      writeFileSync(fd, text);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temporary, file);
  } catch (error) {
    try {
      unlinkSync(temporary);
    } catch {
      // Already gone or never written; the original error is what matters.
    }
    throw error;
  }
}

export function persistToolOutput(
  logsPath: string,
  toolCallId: string,
  text: string,
): string {
  try {
    const directory = join(logsPath, "tool-output");
    mkdirSync(directory, { recursive: true });
    const info = lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink()) {
      throw new Error("not an ordinary output directory");
    }
    // SDK prepareStep rebuilds raw history; unchanged output must reuse its spill.
    const id = toolOutputId(toolCallId, text);
    const file = join(directory, `${id}.txt`);
    let fd: number;
    try {
      fd = openSync(file, "wx", 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      const existing = lstatSync(file);
      if (
        !existing.isFile() ||
        existing.isSymbolicLink() ||
        existing.nlink !== 1 ||
        readFileSync(file, "utf8") !== text
      ) {
        throw new Error("retained output is not an ordinary matching file");
      }
      return `${REFERENCE_PREFIX}${id}`;
    }
    const failures: unknown[] = [];
    try {
      writeFileSync(fd, text);
    } catch (error) {
      failures.push(error);
      try {
        const owned = fstatSync(fd);
        const current = lstatSync(file);
        if (
          current.isFile() &&
          current.nlink === 1 &&
          current.dev === owned.dev &&
          current.ino === owned.ino
        )
          unlinkSync(file);
      } catch (cleanup) {
        failures.push(cleanup);
      }
    }
    try {
      closeSync(fd);
    } catch (cleanup) {
      failures.push(cleanup);
    }
    if (failures.length === 1) throw failures[0];
    if (failures.length > 1)
      throw new AggregateError(failures, "Retained output cleanup failed");
    return `${REFERENCE_PREFIX}${id}`;
  } catch (error) {
    if (error instanceof AggregateError) {
      const failures = error.errors.map(
        (failure) => new Error(unavailableToolOutputMessage(failure)),
      );
      throw new AggregateError(
        failures,
        failures.map((failure) => failure.message).join("; "),
      );
    }
    throw new Error(unavailableToolOutputMessage(error));
  }
}

function utf8Prefix(text: string, bytes: number): string {
  const encoded = Buffer.from(text);
  let end = Math.min(Math.max(0, bytes), encoded.length);
  while (end > 0 && end < encoded.length && (encoded[end] & 0xc0) === 0x80)
    end--;
  return encoded.subarray(0, end).toString("utf8");
}

function utf8Suffix(text: string, bytes: number): string {
  const encoded = Buffer.from(text);
  let start = Math.max(0, encoded.length - Math.max(0, bytes));
  while (start < encoded.length && (encoded[start] & 0xc0) === 0x80) start++;
  return encoded.subarray(start).toString("utf8");
}

function lineCount(text: string): number {
  let count = 1;
  for (const char of text) if (char === "\n") count++;
  return count;
}

export function fitsToolOutputLimits(
  text: string,
  maxBytes = TOOL_OUTPUT_MAX_BYTES,
): boolean {
  return (
    Buffer.byteLength(text) <= maxBytes &&
    lineCount(text) <= TOOL_OUTPUT_MAX_LINES
  );
}

export function readReferenceHint(reference: string): string {
  return `Full output saved as ${reference}. Read the omitted part with read_file (startLine/endLine or byteOffset/byteCount) or search it with grep before drawing conclusions from this result.`;
}

export function boundedOutputPreview(
  text: string,
  marker: string,
  maxBytes = TOOL_OUTPUT_MAX_BYTES,
  maxLines = TOOL_OUTPUT_MAX_LINES,
): string {
  const allLines = text.split("\n");
  if (allLines.length <= maxLines && Buffer.byteLength(text) <= maxBytes)
    return text;
  const bytes = maxBytes - Buffer.byteLength(marker) - 4;
  const lines = maxLines - lineCount(marker) - 3;
  if (bytes <= 0 || lines <= 0) {
    return utf8Prefix(marker, maxBytes)
      .split("\n")
      .slice(0, maxLines)
      .join("\n");
  }
  const headLines = Math.ceil(lines / 2);
  const tailLines = Math.floor(lines / 2);
  if (allLines.length > lines) {
    const head = allLines.slice(0, headLines).join("\n");
    const tail = allLines.slice(-tailLines).join("\n");
    if (Buffer.byteLength(head) + Buffer.byteLength(tail) <= bytes) {
      return `${head}\n\n${marker}\n\n${tail}`;
    }
    return `${utf8Prefix(head, Math.ceil(bytes / 2))}\n\n${marker}\n\n${utf8Suffix(tail, Math.floor(bytes / 2))}`;
  }
  return `${utf8Prefix(text, Math.ceil(bytes / 2))}\n\n${marker}\n\n${utf8Suffix(text, Math.floor(bytes / 2))}`;
}

type TextToolResult = {
  success: boolean;
  error: string;
  command?: string;
  exitCode?: number;
  truncated?: boolean;
  stdoutTruncated?: boolean;
  stderrTruncated?: boolean;
};

export async function toolOutputForModel<T extends TextToolResult>(
  ctx: ToolContext,
  toolCallId: string,
  output: T,
): Promise<{ type: "json"; value: T } | { type: "text"; value: string }> {
  const serialized = JSON.stringify(output);
  const rendered = renderToolOutput(output);
  if (
    Buffer.byteLength(serialized) <= TOOL_OUTPUT_MAX_BYTES &&
    lineCount(rendered) <= TOOL_OUTPUT_MAX_LINES
  ) {
    return { type: "json", value: output };
  }

  const status = `success=${output.success}${output.exitCode === undefined ? "" : `; exitCode=${output.exitCode}`}; capture=${output.truncated || output.stdoutTruncated || output.stderrTruncated ? "INCOMPLETE" : "as returned by executor"}`;
  let notice: string;
  try {
    const reference = persistToolOutput(
      agentLogsDir(ctx),
      toolCallId,
      rendered,
    );
    notice = `Output truncated. ${readReferenceHint(reference)}`;
  } catch {
    notice = "Failed to save captured result. Omitted evidence is unavailable.";
  }
  const header = `${notice}\n${status}\n`;
  return {
    type: "text",
    value: `${header}${boundedOutputPreview(rendered, "... output omitted ...", TOOL_OUTPUT_MAX_BYTES - Buffer.byteLength(header), TOOL_OUTPUT_MAX_LINES - lineCount(header))}`,
  };
}
