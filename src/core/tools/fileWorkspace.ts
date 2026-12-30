import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  link,
  lstat,
  mkdir,
  open,
  realpath,
  rename,
  unlink,
} from "node:fs/promises";
import path from "node:path";
import { createLogger } from "../logger/structured";
import { scopedLogger } from "../util/lazyLogger";
import { remoteFileOperation } from "./fileWorkspaceRemote";
import type { ToolContext } from "./types";

const MAX_FILE_BYTES = 1024 * 1024;
const log = scopedLogger(() => createLogger("file-workspace"));
const localLocks = new Map<string, Promise<void>>();
const sandboxLocks = new WeakMap<object, Map<string, Promise<void>>>();
type FileIdentity = { dev: bigint; ino: bigint };
const linkedTemporaryNames = new Map<string, Map<string, FileIdentity>>();

function paths(ctx: ToolContext) {
  return ctx.sandbox?.type === "windows"
    ? path.win32
    : ctx.sandbox
      ? path.posix
      : path;
}

function contained(root: string, file: string, api: typeof path) {
  const relative = api.relative(root, file);
  return (
    relative !== ".." &&
    !relative.startsWith(`..${api.sep}`) &&
    !api.isAbsolute(relative)
  );
}

function validateWindowsPath(file: string) {
  if (/^\\\\[?.]\\/.test(file))
    throw new Error(
      "Windows device paths are not supported by text file tools",
    );
  const parts = file.slice(path.win32.parse(file).root.length).split("\\");
  if (
    parts.some(
      (part) =>
        /[. ]$|:/.test(part) ||
        /^(con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(part),
    )
  ) {
    throw new Error(
      "Windows file paths cannot contain device names, alternate streams, or trailing dots/spaces",
    );
  }
}

function isMissing(error: unknown) {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

async function canonicalLocal(file: string): Promise<string> {
  try {
    return await realpath(file);
  } catch (error) {
    if (!isMissing(error)) throw error;
    // A dangling symlink is an existing entry, not a missing creation target.
    const entry = await lstat(file).catch((error: unknown) => {
      if (!isMissing(error)) throw error;
      return undefined;
    });
    if (entry?.isSymbolicLink()) throw new Error(`Dangling symlink: ${file}`);
    const parent = path.dirname(file);
    if (parent === file) throw error;
    return path.join(await canonicalLocal(parent), path.basename(file));
  }
}

async function canonicalLocalEntry(file: string): Promise<string> {
  const parent = path.dirname(file);
  if (parent === file) return file;
  return path.join(await canonicalLocal(parent), path.basename(file));
}

async function scopedLocal(
  ctx: ToolContext,
  file: string,
  options: { root?: string; followFinal?: boolean } = {},
) {
  const canonical =
    options.followFinal === false
      ? await canonicalLocalEntry(file)
      : await canonicalLocal(file);
  const boundary = options.root ?? ctx.fileWorkspaceRoot;
  if (boundary && !contained(await canonicalLocal(boundary), canonical, path)) {
    throw new Error(`Path escapes file workspace: ${file}`);
  }
  return canonical;
}

export async function resolveFilePath(
  ctx: ToolContext,
  input: string,
  options: {
    confineToCwd?: boolean;
    followFinal?: boolean;
    timeoutSeconds?: number;
  } = {},
): Promise<string> {
  ctx.abortSignal?.throwIfAborted();
  if (!input || input.includes("\0"))
    throw new Error("File path must be nonempty and contain no NUL bytes");
  const api = paths(ctx);
  const base = ctx.fileWorkspaceRoot ?? ctx.agentCwd;
  if (!api.isAbsolute(base))
    throw new Error("File workspace must be an absolute runtime path");
  const file = api.resolve(base, input);
  if (
    ctx.sandbox?.type === "windows" ||
    (!ctx.sandbox && process.platform === "win32")
  )
    validateWindowsPath(file);
  const root =
    ctx.fileWorkspaceRoot ?? (options.confineToCwd ? ctx.agentCwd : undefined);
  if (ctx.sandbox) {
    const result = await remoteFileOperation(
      ctx,
      {
        action: "resolve",
        path: file,
        root,
        followFinal: options.followFinal,
        createRoot: ctx.fileWorkspaceRoot !== undefined,
      },
      options.timeoutSeconds,
    );
    if (typeof result.path !== "string")
      throw new Error("Sandbox returned no resolved file path");
    return result.path;
  }
  const resolved = await scopedLocal(ctx, file, {
    root,
    followFinal: options.followFinal,
  });
  ctx.abortSignal?.throwIfAborted();
  if (ctx.fileWorkspaceRoot) {
    await mkdir(ctx.fileWorkspaceRoot, { recursive: true });
  }
  return resolved;
}

function decodeText(bytes: Uint8Array): string {
  if (bytes.includes(0))
    throw new Error("Binary files are not supported by text mutation tools");
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw new Error("File is not valid UTF-8 text");
  }
}

async function readLocal(
  file: string,
  maxBytes = MAX_FILE_BYTES,
): Promise<string> {
  const handle = await open(
    file,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0),
  );
  try {
    const info = await handle.stat();
    if (!info.isFile()) throw new Error(`Not an ordinary file: ${file}`);
    if (info.size > maxBytes)
      throw new Error(
        `Text mutation limit is ${maxBytes} bytes; use a bounded read and a smaller file`,
      );
    const buffer = Buffer.alloc(info.size + 1);
    let captured = 0;
    while (captured < buffer.length) {
      const { bytesRead } = await handle.read(
        buffer,
        captured,
        buffer.length - captured,
        captured,
      );
      if (!bytesRead) break;
      captured += bytesRead;
    }
    if (captured > info.size)
      throw new Error("File grew during read; read it again before editing");
    return decodeText(buffer.subarray(0, captured));
  } finally {
    await handle.close();
  }
}

export async function readWorkspaceFile(
  ctx: ToolContext,
  file: string,
  maxBytes = MAX_FILE_BYTES,
): Promise<string> {
  ctx.abortSignal?.throwIfAborted();
  if (ctx.sandbox) {
    const result = await remoteFileOperation(ctx, {
      action: "read",
      path: file,
    });
    if (typeof result.content !== "string")
      throw new Error("Sandbox returned no file content");
    return decodeText(Buffer.from(result.content, "base64"));
  }
  return readLocal(await scopedLocal(ctx, file), maxBytes);
}

export async function withWorkspaceFileLock<T>(
  ctx: ToolContext,
  file: string,
  operation: () => Promise<T>,
): Promise<T> {
  let locks = localLocks;
  if (ctx.sandbox) {
    const existing = sandboxLocks.get(ctx.sandbox);
    if (existing) locks = existing;
    else {
      locks = new Map();
      sandboxLocks.set(ctx.sandbox, locks);
    }
  }
  const normalized = paths(ctx).normalize(file);
  const key = (
    ctx.sandbox
      ? ctx.sandbox.type === "windows"
      : process.platform === "win32"
  )
    ? normalized.toLowerCase()
    : normalized;
  const previous = locks.get(key) ?? Promise.resolve();
  let release = () => {};
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  locks.set(key, current);
  await previous;
  try {
    ctx.abortSignal?.throwIfAborted();
    return await operation();
  } finally {
    release();
    if (locks.get(key) === current) locks.delete(key);
  }
}

function digest(content: string) {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

export function validateWorkspaceFileContent(
  content: string,
  maxBytes = MAX_FILE_BYTES,
): void {
  const bytes = Buffer.from(content, "utf8");
  if (bytes.length > maxBytes)
    throw new Error(`Text mutation limit is ${maxBytes} bytes`);
  decodeText(bytes);
}

export async function assertWorkspaceFileAbsent(
  ctx: ToolContext,
  file: string,
): Promise<void> {
  ctx.abortSignal?.throwIfAborted();
  if (ctx.sandbox) {
    await remoteFileOperation(ctx, { action: "assert_absent", path: file });
    return;
  }
  const target = await scopedLocal(ctx, file);
  const exists = await lstat(target).then(
    () => true,
    (error: unknown) => {
      if (!isMissing(error)) throw error;
      return false;
    },
  );
  if (exists) throw new Error(`File already exists: ${target}`);
}

export async function writeWorkspaceFile(
  ctx: ToolContext,
  file: string,
  content: string,
  options: {
    expected?: string | null;
    timeoutSeconds?: number;
    maxBytes?: number;
    permissions?: number;
  } = {},
): Promise<void> {
  const bytes = Buffer.from(content, "utf8");
  validateWorkspaceFileContent(content, options.maxBytes);
  await withWorkspaceFileLock(ctx, file, async () => {
    if (ctx.sandbox) {
      await remoteFileOperation(
        ctx,
        {
          action: "write",
          path: file,
          content: bytes.toString("base64"),
          exclusive: options.expected === null,
          expectedHash:
            typeof options.expected === "string"
              ? digest(options.expected)
              : undefined,
        },
        options.timeoutSeconds,
      );
      return;
    }
    const target = await scopedLocal(ctx, file);
    const info = await lstat(target).catch((error: unknown) => {
      if (!isMissing(error)) throw error;
      return undefined;
    });
    if (info && !info.isFile())
      throw new Error(`Not an ordinary file: ${target}`);
    if (info && options.expected === null)
      throw new Error(`File already exists: ${target}`);
    if (info && options.expected === undefined)
      await readLocal(target, options.maxBytes);
    const checkExpected = async () => {
      if (
        typeof options.expected === "string" &&
        (await readLocal(target, options.maxBytes)) !== options.expected
      ) {
        throw new Error(
          "File changed since it was read; re-read it and prepare the edit again",
        );
      }
    };
    await checkExpected();
    await mkdir(path.dirname(target), { recursive: true });
    ctx.abortSignal?.throwIfAborted();
    const temporary = path.join(
      path.dirname(target),
      `.${path.basename(target)}.${randomUUID()}.tmp`,
    );
    let committed = false;
    let identity: FileIdentity | undefined;
    try {
      const handle = await open(
        temporary,
        "wx",
        options.permissions ?? (info ? info.mode & 0o777 : 0o666),
      );
      try {
        await handle.writeFile(bytes);
        if (options.permissions !== undefined)
          await handle.chmod(options.permissions);
        else if (info) await handle.chmod(info.mode & 0o777);
        if (options.expected === null)
          identity = await handle.stat({ bigint: true });
      } finally {
        await handle.close();
      }
      await checkExpected();
      ctx.abortSignal?.throwIfAborted();
      if (options.expected === null) await link(temporary, target);
      else await rename(temporary, target);
      committed = true;
    } finally {
      await unlink(temporary).catch((error: unknown) => {
        if (isMissing(error)) return;
        if (!committed) throw error;
        if (identity) {
          const names =
            linkedTemporaryNames.get(target) ?? new Map<string, FileIdentity>();
          names.set(temporary, identity);
          linkedTemporaryNames.set(target, names);
        }
        log.warn("Could not remove temporary name for a committed write", {
          path: temporary,
        });
      });
    }
  });
}

async function deleteLinkedTemporaryNames(target: string): Promise<void> {
  const names = linkedTemporaryNames.get(target);
  if (!names) return;
  for (const [temporary, identity] of names) {
    try {
      const entry = await lstat(temporary, { bigint: true });
      if (entry.dev === identity.dev && entry.ino === identity.ino)
        await unlink(temporary);
    } catch (error) {
      if (!isMissing(error)) throw error;
    }
    names.delete(temporary);
  }
  linkedTemporaryNames.delete(target);
}

export async function deleteWorkspaceFile(
  ctx: ToolContext,
  file: string,
  options: { expected?: string; maxBytes?: number } = {},
): Promise<void> {
  await withWorkspaceFileLock(ctx, file, async () => {
    if (ctx.sandbox) {
      await remoteFileOperation(ctx, {
        action: "delete",
        path: file,
        expectedHash:
          options.expected === undefined ? undefined : digest(options.expected),
      });
      return;
    }
    const target = await scopedLocal(ctx, file, { followFinal: false });
    // Never dereference a final symlink: unlink the named entry, not its target.
    const entry = await lstat(target);
    if (entry.isSymbolicLink() && options.expected !== undefined)
      throw new Error(
        "File changed since it was read; re-read it before deleting",
      );
    if (!entry.isSymbolicLink()) {
      if (
        options.expected !== undefined &&
        entry.size !== Buffer.byteLength(options.expected)
      )
        throw new Error(
          "File changed since it was read; re-read it before deleting",
        );
      const actual = await readLocal(target, options.maxBytes);
      if (options.expected !== undefined && actual !== options.expected) {
        throw new Error(
          "File changed since it was read; re-read it before deleting",
        );
      }
    }
    ctx.abortSignal?.throwIfAborted();
    await deleteLinkedTemporaryNames(target);
    await unlink(target);
  });
}

/** Host session artifacts retain append semantics across independent agent processes. */
export async function appendLocalWorkspaceFile(
  ctx: ToolContext,
  file: string,
  header: string,
  entry: string,
): Promise<void> {
  const resolved = await resolveFilePath(ctx, file);
  await mkdir(path.dirname(resolved), { recursive: true });
  const flags =
    constants.O_WRONLY | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0);
  let handle: Awaited<ReturnType<typeof open>>;
  let content = entry;
  try {
    handle = await open(
      resolved,
      flags | constants.O_CREAT | constants.O_EXCL,
      0o644,
    );
    content = header + entry;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    handle = await open(resolved, flags);
  }
  try {
    await handle.writeFile(content, "utf8");
  } finally {
    await handle.close();
  }
}
