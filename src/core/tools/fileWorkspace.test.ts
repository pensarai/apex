import { execFile } from "node:child_process";
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assertWorkspaceFileAbsent,
  deleteWorkspaceFile,
  readWorkspaceFile,
  resolveFilePath,
  validateWorkspaceFileContent,
  withWorkspaceFileLock,
  writeWorkspaceFile,
} from "./fileWorkspace";
import type { UnifiedSandbox } from "./sandbox";
import type { ToolContext } from "./types";

const unlinkFailure = vi.hoisted(() => ({ path: "" }));
vi.mock("node:fs/promises", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...fs,
    unlink: async (file: Parameters<typeof fs.unlink>[0]) => {
      if (unlinkFailure.path && String(file).startsWith(unlinkFailure.path))
        throw Object.assign(new Error("Synthetic unlink failure"), {
          code: "EACCES",
        });
      return fs.unlink(file);
    },
  };
});

const execute = promisify(execFile);
const roots: string[] = [];
const linux: UnifiedSandbox = {
  type: "linux",
  async execute(command, options) {
    const { stdout, stderr } = await execute("/bin/sh", ["-c", command], {
      cwd: options?.cwd,
      env: { ...process.env, ...options?.envVars },
      timeout: (options?.timeout ?? 30) * 1000,
      maxBuffer: 3 * 1024 * 1024,
    });
    return { stdout, stderr, exitCode: 0, success: true };
  },
};

const windows: UnifiedSandbox = {
  type: "windows",
  async execute(command, options) {
    const { stdout, stderr } = await execute(
      "cmd.exe",
      ["/d", "/s", "/c", command],
      {
        cwd: options?.cwd,
        env: { ...process.env, ...options?.envVars },
        timeout: (options?.timeout ?? 30) * 1000,
        maxBuffer: 3 * 1024 * 1024,
      },
    );
    return { stdout, stderr, exitCode: 0, success: true };
  },
};

afterEach(async () => {
  unlinkFailure.path = "";
  for (const root of roots.splice(0))
    await rm(root, { recursive: true, force: true });
});

async function fixture(sandbox?: UnifiedSandbox) {
  const root = await realpath(
    await mkdtemp(join(tmpdir(), "apex-file-workspace-")),
  );
  roots.push(root);
  const workspace = join(root, "helpers");
  await mkdir(workspace);
  const ctx = {
    agentCwd: root,
    fileWorkspaceRoot: workspace,
    sandbox,
  } as ToolContext;
  return { root, workspace, ctx };
}

it("reports an exclusive write as committed when temporary cleanup fails", async () => {
  const { workspace, ctx } = await fixture();
  const target = join(workspace, "candidate.json");
  unlinkFailure.path = join(workspace, ".candidate.json.");
  await expect(
    writeWorkspaceFile(ctx, target, "synthetic candidate", { expected: null }),
  ).resolves.toBeUndefined();
  await expect(readFile(target, "utf8")).resolves.toBe("synthetic candidate");
  const temporary = (await readdir(workspace)).find((name) =>
    name.startsWith(".candidate.json."),
  );
  expect(temporary).toBeDefined();
  unlinkFailure.path = "";
  await deleteWorkspaceFile(ctx, target, { expected: "synthetic candidate" });
  expect(await readdir(workspace)).toEqual([]);
});

describe.each([
  { name: "local", sandbox: undefined },
  ...(process.platform === "win32"
    ? [{ name: "Windows process adapter", sandbox: windows }]
    : [{ name: "Linux process adapter", sandbox: linux }]),
])("file workspace: $name", ({ sandbox }) => {
  it("creates a configured workspace before resolving its first read path", async () => {
    const { root, workspace, ctx } = await fixture(sandbox);
    await rm(workspace, { recursive: true });
    expect(await resolveFilePath(ctx, ".")).toBe(workspace);
    expect((await stat(workspace)).isDirectory()).toBe(true);
    expect(await resolveFilePath(ctx, "missing.txt")).toBe(
      join(workspace, "missing.txt"),
    );
    await expect(stat(join(workspace, "missing.txt"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    await expect(stat(join(root, "unrelated"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  });

  it("does not create an unscoped working directory during a read", async () => {
    const { root } = await fixture(sandbox);
    const agentCwd = join(root, "absent-cwd");
    await resolveFilePath({ agentCwd, sandbox } as ToolContext, ".", {
      confineToCwd: true,
    });
    await expect(stat(agentCwd)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("does not initialize the workspace for an escaping or aborted request", async () => {
    const { workspace, ctx } = await fixture(sandbox);
    await rm(workspace, { recursive: true });
    await expect(resolveFilePath(ctx, "../outside.txt")).rejects.toThrow(
      /escapes/i,
    );
    await expect(stat(workspace)).rejects.toMatchObject({ code: "ENOENT" });
    ctx.abortSignal = AbortSignal.abort();
    await expect(resolveFilePath(ctx, ".")).rejects.toThrow(/abort/i);
    await expect(stat(workspace)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("resolves relative paths in the file workspace, preserves bytes, and checks stale edits", async () => {
    const { ctx, workspace } = await fixture(sandbox);
    const file = await resolveFilePath(ctx, "nested/helper's café.txt");
    expect(file).toBe(join(workspace, "nested/helper's café.txt"));
    await writeWorkspaceFile(ctx, file, "\uFEFFold\r\n", { expected: null });
    expect(await readWorkspaceFile(ctx, file)).toBe("\uFEFFold\r\n");
    await expect(
      writeWorkspaceFile(ctx, file, "clobber", { expected: "old\n" }),
    ).rejects.toThrow(/changed/i);
    expect(await readFile(file, "utf8")).toBe("\uFEFFold\r\n");
    await writeWorkspaceFile(ctx, file, "\uFEFFnew\r\n", {
      expected: "\uFEFFold\r\n",
    });
    await expect(
      deleteWorkspaceFile(ctx, file, { expected: "stale" }),
    ).rejects.toThrow(/changed/i);
    await deleteWorkspaceFile(ctx, file, { expected: "\uFEFFnew\r\n" });
    await expect(readFile(file)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("admits one exclusive creator and preserves the winner", async () => {
    const { ctx } = await fixture(sandbox);
    const file = await resolveFilePath(ctx, "new.txt");
    const outcomes = await Promise.allSettled(
      ["first", "second"].map((content) =>
        writeWorkspaceFile(ctx, file, content, { expected: null }),
      ),
    );
    expect(outcomes.filter((x) => x.status === "fulfilled")).toHaveLength(1);
    expect(await readFile(file, "utf8")).toBe(
      outcomes[0].status === "fulfilled" ? "first" : "second",
    );
  });

  it.each([
    "root",
    "ancestor",
  ])("supports a workspace with a linked %s while rejecting links below it", async (location) => {
    const { root, workspace, ctx } = await fixture(sandbox);
    const alias = join(root, "alias");
    const linkType = process.platform === "win32" ? "junction" : "dir";
    await symlink(location === "root" ? workspace : root, alias, linkType);
    ctx.fileWorkspaceRoot =
      location === "root" ? alias : join(alias, "helpers");
    const file = await resolveFilePath(ctx, "nested/helper.txt");
    await writeWorkspaceFile(ctx, file, "before", { expected: null });
    expect(await readWorkspaceFile(ctx, file)).toBe("before");
    await writeWorkspaceFile(ctx, file, "after", { expected: "before" });
    expect(await readFile(join(workspace, "nested/helper.txt"), "utf8")).toBe(
      "after",
    );
    await deleteWorkspaceFile(ctx, file, { expected: "after" });
    await expect(readFile(file)).rejects.toMatchObject({ code: "ENOENT" });

    const outside = join(root, "outside");
    await mkdir(outside);
    await symlink(outside, join(workspace, "escape"), linkType);
    await expect(resolveFilePath(ctx, "escape/new.txt")).rejects.toThrow(
      /escapes|reparse/i,
    );

    ctx.agentCwd = ctx.fileWorkspaceRoot;
    ctx.fileWorkspaceRoot = undefined;
    await expect(
      resolveFilePath(ctx, "nested/helper.txt", { confineToCwd: true }),
    ).resolves.toBe(file);
  });

  it("refuses traversal and an existing symlink to an outside directory", async () => {
    const { root, workspace, ctx } = await fixture(sandbox);
    const outside = join(root, "target");
    await mkdir(outside);
    await writeFile(join(outside, "source.txt"), "source");
    await symlink(
      outside,
      join(workspace, "escape"),
      process.platform === "win32" ? "junction" : "dir",
    );
    await expect(resolveFilePath(ctx, "../target/source.txt")).rejects.toThrow(
      /escapes|reparse/i,
    );
    await expect(resolveFilePath(ctx, "escape/source.txt")).rejects.toThrow(
      /escapes|reparse/i,
    );
    await expect(resolveFilePath(ctx, "escape/new.txt")).rejects.toThrow(
      /escapes|reparse/i,
    );
    await expect(
      readWorkspaceFile(ctx, join(outside, "source.txt")),
    ).rejects.toThrow(/escapes|reparse/i);
    await expect(
      writeWorkspaceFile(ctx, join(outside, "new.txt"), "wrong"),
    ).rejects.toThrow(/escapes|reparse/i);
    expect(await resolveFilePath(ctx, "..cache/new.txt")).toBe(
      join(workspace, "..cache/new.txt"),
    );
  });

  it("preflights absent targets without creating anything", async () => {
    const { ctx, workspace } = await fixture(sandbox);
    const file = await resolveFilePath(ctx, "pending/new.txt");
    await expect(assertWorkspaceFileAbsent(ctx, file)).resolves.toBeUndefined();
    await expect(stat(join(workspace, "pending"))).rejects.toMatchObject({
      code: "ENOENT",
    });
    await writeWorkspaceFile(ctx, file, "existing", { expected: null });
    await expect(assertWorkspaceFileAbsent(ctx, file)).rejects.toThrow(
      /already exists/i,
    );
  });

  it("bounds reads and refuses binary, invalid UTF-8, and directories", async () => {
    const { workspace, ctx } = await fixture(sandbox);
    for (const [name, content] of [
      ["large", Buffer.alloc(1024 * 1024 + 1, 97)],
      ["binary", Buffer.from([0, 1])],
      ["invalid", Buffer.from([0xff])],
    ] as const) {
      const file = join(workspace, name);
      await writeFile(file, content);
      await expect(readWorkspaceFile(ctx, file)).rejects.toThrow();
    }
    await expect(readWorkspaceFile(ctx, workspace)).rejects.toThrow(
      /ordinary|directory/i,
    );
  });

  it("transports a code file larger than one environment chunk", async () => {
    const { ctx } = await fixture(sandbox);
    const file = await resolveFilePath(ctx, "large-helper.txt");
    const content = "const message = 'café';\n".repeat(3000);
    await writeWorkspaceFile(ctx, file, content, { expected: null });
    expect(await readWorkspaceFile(ctx, file)).toBe(content);
    expect(await readFile(file, "utf8")).toBe(content);
  });

  it.skipIf(process.platform === "win32")(
    "rejects a dangling parent symlink",
    async () => {
      const { ctx, workspace } = await fixture(sandbox);
      await symlink(join(workspace, "missing"), join(workspace, "dangling"));
      await expect(resolveFilePath(ctx, "dangling/new.txt")).rejects.toThrow(
        /Dangling/i,
      );
      await expect(stat(join(workspace, "missing"))).rejects.toMatchObject({
        code: "ENOENT",
      });
    },
  );

  it.skipIf(process.platform === "win32")(
    "preserves executable permissions on replacement",
    async () => {
      const { ctx } = await fixture(sandbox);
      const file = await resolveFilePath(ctx, "helper.sh");
      await writeFile(file, "old");
      await chmod(file, 0o751);
      await writeWorkspaceFile(ctx, file, "new", { expected: "old" });
      expect((await stat(file)).mode & 0o777).toBe(0o751);
    },
  );

  it("does not interpolate shell syntax in paths or contents", async () => {
    const { ctx, workspace } = await fixture(sandbox);
    const file = await resolveFilePath(ctx, "$(touch injected)' helper.txt");
    await writeWorkspaceFile(ctx, file, "$HOME `id` ' literal", {
      expected: null,
    });
    expect(await readWorkspaceFile(ctx, file)).toBe("$HOME `id` ' literal");
    await expect(stat(join(workspace, "injected"))).rejects.toMatchObject({
      code: "ENOENT",
    });
  });
});

it("releases failed locks and rejects cancelled queued operations", async () => {
  const { ctx } = await fixture();
  const file = await resolveFilePath(ctx, "file.txt");
  await expect(
    withWorkspaceFileLock(ctx, file, async () => {
      throw new Error("operation failed");
    }),
  ).rejects.toThrow("operation failed");
  await expect(
    withWorkspaceFileLock(ctx, file, async () => "next"),
  ).resolves.toBe("next");
  ctx.abortSignal = AbortSignal.abort();
  await expect(writeWorkspaceFile(ctx, file, "cancelled")).rejects.toThrow();
  await expect(stat(file)).rejects.toMatchObject({ code: "ENOENT" });
});

it("rejects invalid prepared output before a write is attempted", () => {
  expect(() => validateWorkspaceFileContent("valid\n")).not.toThrow();
  expect(() => validateWorkspaceFileContent("binary\0")).toThrow(/Binary/i);
  expect(() =>
    validateWorkspaceFileContent("x".repeat(1024 * 1024 + 1)),
  ).toThrow(/limit/i);
});

it("does not read or write a host decoy after a sandbox failure", async () => {
  const { workspace, ctx } = await fixture({
    type: "linux",
    execute: async () => {
      throw new Error("remote offline");
    },
  });
  const file = join(workspace, "decoy.txt");
  await writeFile(file, "host decoy");
  await expect(readWorkspaceFile(ctx, file)).rejects.toThrow("remote offline");
  await expect(
    writeWorkspaceFile(ctx, file, "remote contents"),
  ).rejects.toThrow("remote offline");
  expect(await readFile(file, "utf8")).toBe("host decoy");
});

it.each([
  "CON",
  "NUL.txt",
  "file.txt:stream",
  "folder.\\file.txt",
  "\\\\.\\NUL",
])("rejects Windows special path %s before execution", async (input) => {
  let calls = 0;
  const sandbox: UnifiedSandbox = {
    type: "windows",
    execute: async () => {
      calls++;
      throw new Error("Unexpected execution");
    },
  };
  const ctx = { agentCwd: "C:\\helpers", sandbox } as ToolContext;
  await expect(resolveFilePath(ctx, input)).rejects.toThrow(/Windows/);
  expect(calls).toBe(0);
});
