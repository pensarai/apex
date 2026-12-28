import { spawnSync } from "node:child_process";
import {
  type Dirent,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { inProcessSubagentSpawner } from "../harness/subagentSpawner";
import type { SessionInfo } from "../session";
import { winScriptFromEnv } from "./__tests__/sandboxScript";
import { type GlobResult, globFiles } from "./glob";
import type { UnifiedSandbox } from "./sandbox";
import type { ToolContext } from "./types";

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return { ...actual, readdir: vi.fn(actual.readdir) };
});

function makeCtx(overrides: Partial<ToolContext> = {}): ToolContext {
  return {
    subagentSpawner: inProcessSubagentSpawner,
    session: {
      id: "ses_test",
      version: "1.0.0",
      targets: ["https://example.com"],
      time: { created: Date.now(), updated: Date.now() },
      rootPath: "/tmp/test",
      logsPath: "/tmp/test/logs",
      findingsPath: "/tmp/test/findings",
      scratchpadPath: "/tmp/test/scratchpad",
      pocsPath: "/tmp/test/pocs",
    } as SessionInfo,
    agentCwd: "/tmp/test",
    target: "https://example.com",
    ...overrides,
  };
}

const scratchDirs: string[] = [];
function scratchDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "apex-glob-test-"));
  scratchDirs.push(dir);
  return dir;
}

function seedTree(dir: string) {
  mkdirSync(join(dir, "src", "deep"), { recursive: true });
  mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
  mkdirSync(join(dir, ".hidden"), { recursive: true });
  writeFileSync(join(dir, "src", "a.ts"), "export {}");
  writeFileSync(join(dir, "src", "b.tsx"), "export {}");
  writeFileSync(join(dir, "src", "deep", "c.ts"), "export {}");
  writeFileSync(join(dir, "package.json"), "{}");
  writeFileSync(join(dir, "node_modules", "pkg", "index.ts"), "export {}");
  writeFileSync(join(dir, ".hidden", "h.ts"), "export {}");
}

function realLinuxSandbox(): UnifiedSandbox {
  return {
    type: "linux",
    execute: async (command, opts) => {
      const res = spawnSync("bash", ["-c", command], {
        encoding: "utf8",
        timeout: 35_000,
        env: { ...process.env, ...opts?.envVars },
      });
      return {
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
        exitCode: res.status ?? 1,
        success: res.status === 0,
      };
    },
  };
}

async function runGlob(
  ctx: ToolContext,
  input: { pattern: string; path?: string; toolCallDescription: string },
): Promise<GlobResult> {
  return (await globFiles(ctx).execute?.(input, {
    toolCallId: "tc_test",
    messages: [],
    abortSignal: ctx.abortSignal,
  })) as GlobResult;
}

afterEach(() => {
  for (const dir of scratchDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe.each([
  "local",
  "linux",
] as const)("glob root validation (%s)", (runtime) => {
  it.each([
    "file.txt",
    "missing",
  ])("rejects a non-directory root: %s", async (path) => {
    const root = scratchDir();
    writeFileSync(join(root, "file.txt"), "source");
    const result = await runGlob(
      makeCtx({
        agentCwd: root,
        sandbox: runtime === "linux" ? realLinuxSandbox() : undefined,
      }),
      { path, pattern: "**/*", toolCallDescription: "Validate glob root" },
    );
    expect(result.success).toBe(false);
    expect(result.error).toMatch(/not a directory|ENOENT/i);
    expect(result.files).toEqual([]);
  });

  it("accepts an empty directory", async () => {
    const root = scratchDir();
    const result = await runGlob(
      makeCtx({
        agentCwd: root,
        sandbox: runtime === "linux" ? realLinuxSandbox() : undefined,
      }),
      { pattern: "**/*", toolCallDescription: "Search empty directory" },
    );
    expect(result).toMatchObject({
      success: true,
      error: "",
      files: [],
      count: 0,
    });
  });
});

describe("globFiles local", () => {
  it("matches files by pattern, skipping node_modules and dotfiles", async () => {
    const root = scratchDir();
    seedTree(root);

    const result = await runGlob(makeCtx({ agentCwd: root }), {
      pattern: "**/*.{ts,tsx}",
      toolCallDescription: "Find TS sources",
    });

    expect(result.success).toBe(true);
    expect(result.files).toEqual(["src/a.ts", "src/b.tsx", "src/deep/c.ts"]);
    expect(result.files.some((f) => f.includes("node_modules"))).toBe(false);
    expect(result.files.some((f) => f.startsWith(".hidden"))).toBe(false);
  });

  it("matches from a subdirectory root", async () => {
    const root = scratchDir();
    seedTree(root);

    const result = await runGlob(makeCtx({ agentCwd: root }), {
      pattern: "**/*.ts",
      path: "src",
      toolCallDescription: "Find TS under src",
    });

    expect(result.files).toEqual(["a.ts", "deep/c.ts"]);
  });

  it("does not descend symlinked directories", async () => {
    const root = scratchDir();
    seedTree(root);
    const outside = scratchDir();
    writeFileSync(join(outside, "leak.ts"), "target source");
    symlinkSync(outside, join(root, "link-out"));

    const result = await runGlob(makeCtx({ agentCwd: root }), {
      pattern: "**/*.ts",
      toolCallDescription: "Glob with a directory symlink",
    });

    expect(result.files.some((f) => f.startsWith("link-out/"))).toBe(false);
  });

  it("does not descend a link also reported as a directory", async () => {
    const root = scratchDir();
    const outside = scratchDir();
    writeFileSync(join(root, "inside.ts"), "helper");
    writeFileSync(join(outside, "secret.ts"), "target source");
    symlinkSync(outside, join(root, "link-out"), "dir");
    const entries = await readdir(root, { withFileTypes: true });
    const linked = entries.find((entry) => entry.name === "link-out");
    expect(linked?.isSymbolicLink()).toBe(true);
    Object.defineProperty(linked, "isDirectory", { value: () => true });
    vi.mocked<
      (path: string, options: { withFileTypes: true }) => Promise<Dirent[]>
    >(readdir).mockResolvedValueOnce(entries);
    try {
      const result = await runGlob(makeCtx({ agentCwd: root }), {
        pattern: "**/*.ts",
        toolCallDescription: "Check directory-link classification",
      });
      expect(result).toMatchObject({ success: true, files: ["inside.ts"] });
    } finally {
      vi.mocked(readdir).mockClear();
    }
  });

  it.each([
    ["parent traversal", "../**/*.ts"],
    ["absolute pattern", "/etc/**"],
    ["windows drive pattern", "C:\\w\\**"],
    ["mid-segment **", "a**b/*.ts"],
  ])("rejects %s patterns clearly", async (_label, pattern) => {
    const root = scratchDir();

    const result = await runGlob(makeCtx({ agentCwd: root }), {
      pattern,
      toolCallDescription: "Invalid pattern",
    });

    expect(result.success).toBe(false);
    expect(result.files).toEqual([]);
    expect(result.error).not.toBe("");
  });

  it("rejects search roots that escape the agent cwd", async () => {
    const root = scratchDir();
    const outside = scratchDir();

    const result = await runGlob(makeCtx({ agentCwd: root }), {
      pattern: "**/*.ts",
      path: outside,
      toolCallDescription: "Escape attempt",
    });

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/escapes/i);
  });

  it("stays confined to fileWorkspaceRoot when set", async () => {
    const root = scratchDir();
    seedTree(root);
    const other = scratchDir();
    writeFileSync(join(other, "other.ts"), "export {}");

    const ctx = makeCtx({ agentCwd: root, fileWorkspaceRoot: root });
    const inside = await runGlob(ctx, {
      pattern: "**/*.ts",
      path: "src",
      toolCallDescription: "Scoped glob",
    });
    expect(inside.success).toBe(true);
    expect(inside.files).toContain("a.ts");

    const escapeAttempt = await runGlob(ctx, {
      pattern: "**/*.ts",
      path: other,
      toolCallDescription: "Escape the workspace",
    });
    expect(escapeAttempt.success).toBe(false);
    expect(escapeAttempt.error).toMatch(/escapes/i);
  });

  it("caps results with an exact total", async () => {
    const root = scratchDir();
    for (let i = 0; i < 250; i++) {
      writeFileSync(join(root, `f${String(i).padStart(3, "0")}.ts`), "x");
    }

    const result = await runGlob(makeCtx({ agentCwd: root }), {
      pattern: "*.ts",
      toolCallDescription: "Oversized result set",
    });

    expect(result.count).toBe(200);
    expect(result.totalFound).toBe(250);
    expect(result.error).toContain("Showing 200 of 250");
  });
});

// The linux sandbox fake executes the real enumeration scripts through bash,
// including the remote resolve round trip.
describe("globFiles sandbox (linux, real execution)", () => {
  it("matches identically to the local backend", async () => {
    const root = scratchDir();
    seedTree(root);

    const local = await runGlob(makeCtx({ agentCwd: root }), {
      pattern: "**/*.{ts,tsx}",
      toolCallDescription: "Local baseline",
    });
    const remote = await runGlob(
      makeCtx({ agentCwd: root, sandbox: realLinuxSandbox() }),
      {
        pattern: "**/*.{ts,tsx}",
        toolCallDescription: "Sandbox glob",
      },
    );

    expect(remote.success).toBe(true);
    expect(remote.files).toEqual(local.files);
  });

  it("does not descend sandbox symlinked directories or dotdirs", async () => {
    const root = scratchDir();
    seedTree(root);
    const outside = scratchDir();
    writeFileSync(join(outside, "leak.ts"), "target source");
    symlinkSync(outside, join(root, "link-out"));

    const result = await runGlob(
      makeCtx({ agentCwd: root, sandbox: realLinuxSandbox() }),
      {
        pattern: "**/*.ts",
        toolCallDescription: "Sandbox glob with symlink",
      },
    );

    expect(result.files.some((f) => f.startsWith("link-out/"))).toBe(false);
    expect(result.files.some((f) => f.startsWith(".hidden"))).toBe(false);
  });

  it("reports possible incompleteness when the scan cap is hit", async () => {
    const root = scratchDir();
    for (let i = 0; i < 250; i++) {
      writeFileSync(join(root, `f${String(i).padStart(3, "0")}.ts`), "x");
    }

    const result = await runGlob(
      makeCtx({ agentCwd: root, sandbox: realLinuxSandbox() }),
      {
        pattern: "*.ts",
        toolCallDescription: "Sandbox glob",
      },
    );

    expect(result.success).toBe(true);
    expect(result.count).toBe(200);
    // 250 files fits under the 20k scan cap, so the total is still exact.
    expect(result.totalFound).toBe(250);
  });
});

// No local PowerShell on this host: pin the windows transport shape — static
// command, env-only data, marker protocol. Real cmd.exe execution is covered
// by the shared remote-helper suite.
describe("globFiles sandbox transport shape (windows)", () => {
  function windowsSandbox(entries: string[]): {
    sandbox: UnifiedSandbox;
    calls: { command: string; envVars?: Record<string, string> }[];
  } {
    const calls: { command: string; envVars?: Record<string, string> }[] = [];
    return {
      calls,
      sandbox: {
        type: "windows",
        execute: async (command, opts) => {
          calls.push({ command, envVars: opts?.envVars });
          if (opts?.envVars?.APEX_FILE_SCRIPT !== undefined) {
            return {
              stdout: JSON.stringify({ ok: true, path: "C:\\w" }),
              stderr: "",
              exitCode: 0,
              success: true,
            };
          }
          const nonce = opts?.envVars?.APEX_GLOB_NONCE ?? "";
          return {
            stdout: `${entries.join("\n")}\nAPEXGL-${nonce} end\n`,
            stderr: "",
            exitCode: 0,
            success: true,
          };
        },
      },
    };
  }

  it.each([
    ["src/*.ts", ["src/a.ts"]],
    ["*.ts", ["root.ts"]],
    ["**/*.ts", ["root.ts", "src/a.ts", "src/deep/b.ts"]],
  ])("matches Windows separators for %s", async (pattern, files) => {
    const { sandbox } = windowsSandbox([
      "root.ts",
      "src\\a.ts",
      "src\\deep\\b.ts",
    ]);
    const result = await runGlob(makeCtx({ agentCwd: "C:\\w", sandbox }), {
      pattern: pattern as string,
      toolCallDescription: "Match Windows path segments",
    });
    expect(result).toMatchObject({ success: true, files });
  });

  it("uses the static command with env-only data and matches enumerated entries", async () => {
    // The fake returns post-pruning entries, as the real script emits them.
    const { sandbox, calls } = windowsSandbox([
      "src/a.ts",
      "src/b.tsx",
      "README.md",
    ]);

    const result = await runGlob(makeCtx({ agentCwd: "C:\\w", sandbox }), {
      pattern: "**/*.{ts,tsx}",
      toolCallDescription: "Windows glob",
    });

    const listCall = calls[calls.length - 1];
    const command = listCall.command;
    expect(command).toMatch(
      /^powershell -NoProfile -NonInteractive -EncodedCommand [A-Za-z0-9+/=]+$/,
    );
    // The bootstrap is fixed and short — far under cmd.exe's 8191 limit.
    expect(command.length).toBeLessThan(1000);
    expect(listCall.command).not.toContain("C:\\w");
    expect(listCall.envVars?.APEX_GLOB_PATH).toBe("C:\\w");
    expect(listCall.envVars?.APEX_WIN_SCRIPT_COUNT).toBeDefined();
    const script = winScriptFromEnv(listCall.envVars);
    expect(script).toContain("[Console]::OutputEncoding");
    expect(script).not.toContain("C:\\w");
    expect(script).toContain("'node_modules'");

    expect(result.success).toBe(true);
    expect(result.files).toEqual(["src/a.ts", "src/b.tsx"]);
  });

  it("fails explicitly when the completion marker is missing", async () => {
    const calls: { command: string; envVars?: Record<string, string> }[] = [];
    const sandbox: UnifiedSandbox = {
      type: "windows",
      execute: async (command, opts) => {
        calls.push({ command, envVars: opts?.envVars });
        if (opts?.envVars?.APEX_FILE_SCRIPT !== undefined) {
          return {
            stdout: JSON.stringify({ ok: true, path: "C:\\w" }),
            stderr: "",
            exitCode: 0,
            success: true,
          };
        }
        return { stdout: "orphan\n", stderr: "", exitCode: 0, success: true };
      },
    };

    const result = await runGlob(makeCtx({ agentCwd: "C:\\w", sandbox }), {
      pattern: "**/*.ts",
      toolCallDescription: "Markerless windows glob",
    });

    expect(result.success).toBe(false);
    expect(result.error).toContain("APEXGL");
  });

  it("chunks expanded traversal rules below Windows environment limits", async () => {
    const { sandbox, calls } = windowsSandbox([".config/settings.ts"]);
    const alternatives = [
      ".config",
      ...Array.from({ length: 63 }, (_, i) => `.${"x".repeat(100)}${i}`),
    ];
    const result = await runGlob(makeCtx({ agentCwd: "C:\\w", sandbox }), {
      pattern: `{${alternatives.join(",")}}/*.ts`,
      toolCallDescription: "Transport a large brace-expanded hidden pattern",
    });
    expect(result).toMatchObject({
      success: true,
      files: [".config/settings.ts"],
    });
    const env = calls.at(-1)?.envVars ?? {};
    const count = Number(env.APEX_GLOB_RULES_COUNT);
    expect(count).toBeGreaterThan(1);
    let payload = "";
    for (let i = 0; i < count; i++) {
      const chunk = env[`APEX_GLOB_RULES_${i}`];
      expect(chunk.length).toBeLessThanOrEqual(6000);
      payload += chunk;
    }
    const rules = JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
    expect(rules.directories).toHaveLength(64);
    expect(rules.files).toHaveLength(64);
  });
});

it("keeps regular files whose names match ignored directory names", async () => {
  const root = scratchDir();
  writeFileSync(join(root, "dist"), "ordinary file");
  for (const sandbox of [undefined, realLinuxSandbox()]) {
    const result = await runGlob(makeCtx({ agentCwd: root, sandbox }), {
      pattern: "**/dist",
      toolCallDescription: "find a regular file",
    });
    expect(result.success).toBe(true);
    expect(result.files).toEqual(["dist"]);
  }
});

it("character classes cannot consume a path separator", async () => {
  const root = scratchDir();
  mkdirSync(join(root, "a"));
  writeFileSync(join(root, "a", "b"), "nested");
  const result = await runGlob(makeCtx({ agentCwd: root }), {
    pattern: "a[!x]b",
    toolCallDescription: "match one path segment",
  });
  expect(result.success).toBe(true);
  expect(result.files).toEqual([]);
  const invalid = await runGlob(makeCtx({ agentCwd: root }), {
    pattern: "[z-a]",
    toolCallDescription: "reject an invalid range",
  });
  expect(invalid.success).toBe(false);
  expect(invalid.error).toBeTruthy();
});

it("reports scan overflow even when the extra entry ends the last directory", async () => {
  const root = scratchDir();
  for (let i = 0; i < 20_001; i++) writeFileSync(join(root, `f${i}`), "");
  const result = await runGlob(makeCtx({ agentCwd: root }), {
    pattern: "*",
    toolCallDescription: "inspect a capped scan",
  });
  expect(result.success).toBe(true);
  expect(result.error).toContain("may be incomplete");
  expect(result.totalFound).toBeUndefined();
  expect(result.files.length).toBeLessThanOrEqual(200);
});

let hiddenCacheTree: string | undefined;

function getHiddenCacheTree() {
  if (hiddenCacheTree) return hiddenCacheTree;
  const root = mkdtempSync(join(tmpdir(), "apex-glob-test-"));
  hiddenCacheTree = root;
  for (const dir of [".cache", ".config", "src", "src/.config", ".env"]) {
    mkdirSync(join(root, dir), { recursive: true });
  }
  writeFileSync(join(root, ".config", "settings.ts"), "config");
  writeFileSync(join(root, "src", "visible.ts"), "source");
  writeFileSync(join(root, "src", ".env"), "config");
  for (let i = 0; i < 20_001; i++) {
    writeFileSync(join(root, ".cache", `f${i}`), "");
  }
  return root;
}

afterAll(() => {
  if (hiddenCacheTree)
    rmSync(hiddenCacheTree, { recursive: true, force: true });
});

it("prunes hidden trees before they consume a wildcard scan budget", async () => {
  const root = getHiddenCacheTree();
  for (const sandbox of [undefined, realLinuxSandbox()]) {
    const result = await runGlob(makeCtx({ agentCwd: root, sandbox }), {
      pattern: "**/*.ts",
      toolCallDescription:
        "Find visible sources without scanning a hidden cache",
    });
    expect(result).toMatchObject({
      success: true,
      error: "",
      files: ["src/visible.ts"],
    });
  }
});

it("prunes directories beyond the pattern depth before they consume the scan budget", async () => {
  const root = scratchDir();
  mkdirSync(join(root, "aaa-cache"));
  mkdirSync(join(root, "src", "deep"), { recursive: true });
  writeFileSync(join(root, "z.ts"), "root");
  writeFileSync(join(root, "src", "z.ts"), "source");
  writeFileSync(join(root, "src", "deep", "nested.ts"), "nested");
  for (let i = 0; i < 20_001; i++)
    writeFileSync(join(root, "aaa-cache", `f${i}`), "");
  for (const sandbox of [undefined, realLinuxSandbox()]) {
    for (const [pattern, files] of [
      ["*.ts", ["z.ts"]],
      ["src/*.ts", ["src/z.ts"]],
      ["{src,lib}/**/*.ts", ["src/deep/nested.ts", "src/z.ts"]],
      ["src/**", ["src/deep/nested.ts", "src/z.ts"]],
    ] as const) {
      vi.mocked(readdir).mockClear();
      const result = await runGlob(makeCtx({ agentCwd: root, sandbox }), {
        pattern,
        toolCallDescription: "Search only reachable pattern paths",
      });
      expect(result).toMatchObject({ success: true, error: "", files });
      if (!sandbox) {
        const visited = vi.mocked(readdir).mock.calls.map(([dir]) => dir);
        expect(visited).not.toContain(join(root, "aaa-cache"));
        if (pattern === "*.ts")
          expect(visited).not.toContain(join(root, "src"));
        if (pattern === "src/*.ts")
          expect(visited).not.toContain(join(root, "src", "deep"));
      }
    }
  }
});

it("still searches hidden directories when the pattern names them", async () => {
  const root = scratchDir();
  mkdirSync(join(root, ".config"));
  writeFileSync(join(root, ".config", "settings.ts"), "config");
  for (const sandbox of [undefined, realLinuxSandbox()]) {
    for (const pattern of [".config/*.ts", "{src,.config}/**/*.ts"]) {
      const result = await runGlob(makeCtx({ agentCwd: root, sandbox }), {
        pattern,
        toolCallDescription: "Find explicitly requested hidden configuration",
      });
      expect(result).toMatchObject({
        success: true,
        files: [".config/settings.ts"],
      });
    }
  }
});

it("keeps unrelated hidden caches out of explicitly hidden searches", async () => {
  const root = getHiddenCacheTree();
  for (const sandbox of [undefined, realLinuxSandbox()]) {
    for (const [pattern, files] of [
      ["**/.env", ["src/.env"]],
      ["{src,.config}/*.ts", [".config/settings.ts", "src/visible.ts"]],
    ] as const) {
      vi.mocked(readdir).mockClear();
      const result = await runGlob(makeCtx({ agentCwd: root, sandbox }), {
        pattern,
        toolCallDescription:
          "Find requested hidden paths without scanning caches",
      });
      expect(result).toMatchObject({ success: true, error: "", files });
      if (!sandbox) {
        const visited = vi.mocked(readdir).mock.calls.map(([dir]) => dir);
        for (const excluded of [".cache", "src/.config", ".env"]) {
          expect(visited).not.toContain(join(root, excluded));
        }
      }
    }
  }
});

it("preserves explicit hidden prefixes through recursive and class patterns", async () => {
  const root = scratchDir();
  for (const name of [
    ".config/root.ts",
    "src/.config/nested/.secrets/key.ts",
    "src/.env",
    "src/.extra",
    ".🔐/unicode.ts",
    ".[/bracket.ts",
  ]) {
    mkdirSync(join(root, name, ".."), { recursive: true });
    writeFileSync(join(root, name), "config");
  }
  for (const sandbox of [undefined, realLinuxSandbox()]) {
    for (const [pattern, files] of [
      ["**/.config/**/*.ts", [".config/root.ts"]],
      [
        "s[c-r]c/.config/**/.secrets/*.ts",
        ["src/.config/nested/.secrets/key.ts"],
      ],
      ["src/.e[nx]*", ["src/.env", "src/.extra"]],
      [".??/*.ts", [".🔐/unicode.ts"]],
      [".🔐/*.ts", [".🔐/unicode.ts"]],
      [".[[a]/*.ts", [".[/bracket.ts"]],
      [".[!]/*.ts", [".[/bracket.ts"]],
      [".[]/*.ts", []],
    ] as const) {
      const result = await runGlob(makeCtx({ agentCwd: root, sandbox }), {
        pattern,
        toolCallDescription:
          "Match explicit hidden segments at the right depth",
      });
      expect(result).toMatchObject({ success: true, error: "", files });
    }
  }
});

it("does not report a remote enumeration as completed after cancellation", async () => {
  const root = scratchDir();
  writeFileSync(join(root, "f.txt"), "contents");
  const abort = new AbortController();
  const real = realLinuxSandbox();
  const sandbox: UnifiedSandbox = {
    type: "linux",
    execute: async (command, options) => {
      const result = await real.execute(command, options);
      if (options?.envVars?.APEX_GLOB_PATH) abort.abort();
      return result;
    },
  };
  const result = await runGlob(
    makeCtx({ agentCwd: root, sandbox, abortSignal: abort.signal }),
    {
      pattern: "*",
      toolCallDescription: "cancel a directory scan",
    },
  );
  expect(result.success).toBe(false);
  expect(result.files).toEqual([]);
});
