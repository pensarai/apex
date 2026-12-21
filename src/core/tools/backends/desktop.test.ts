import { execFile, spawnSync } from "node:child_process";
import { promisify } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CODE_MODE_DIRECT_TOOL_NAMES } from "../../code-mode/tools";
import { computerUse } from "../computerUse";
import { createToolsForNames, PLAN_MODE_TOOL_NAMES } from "../index";
import type { ToolContext } from "../types";
import { nativeDesktopBrowserHeadless } from "./desktop";
import {
  MAC_DESKTOP_SCRIPT,
  WINDOWS_DESKTOP_INTEROP,
  WINDOWS_DESKTOP_SCRIPT,
} from "./desktopNative";
import { LocalBackends } from "./local";

const run = promisify(execFile);
const context = (options: Partial<ToolContext> = {}) =>
  ({
    display: ":12",
    session: { rootPath: "/fixture" },
    ...options,
  }) as ToolContext;

afterEach(() => vi.unstubAllEnvs());

describe("desktop tool routing", () => {
  it("keeps desktop input out of plan mode and serves screenshots through the direct tool", () => {
    expect(PLAN_MODE_TOOL_NAMES).not.toContain("computer_use");
    expect(CODE_MODE_DIRECT_TOOL_NAMES).toContain("computer_use");
  });

  it("requires local opt-in and never falls back to the host with a remote executor", () => {
    vi.stubEnv("APEX_COMPUTER_USE", "0");
    expect(createToolsForNames(context(), ["computer_use"])).toEqual({});
    const injected = LocalBackends(context());
    vi.stubEnv("APEX_COMPUTER_USE", "1");
    expect(
      createToolsForNames(context({ backends: injected }), ["computer_use"]),
    ).toEqual({});
    const sandbox = { type: "linux", execute: vi.fn() } as const;
    expect(createToolsForNames(context({ sandbox }), ["computer_use"])).toEqual(
      {},
    );
  });

  it.each([
    "darwin",
    "win32",
  ] as const)("uses a headed managed browser for the enabled %s desktop", (platform) => {
    const scoped = context({ target: "https://example.test" });
    vi.stubEnv("APEX_COMPUTER_USE", "0");
    expect(nativeDesktopBrowserHeadless(context(), platform)).toBeUndefined();
    vi.stubEnv("APEX_COMPUTER_USE", "1");
    expect(nativeDesktopBrowserHeadless(context(), platform)).toBe(false);
    expect(nativeDesktopBrowserHeadless(scoped, platform)).toBeUndefined();
    vi.stubEnv("APEX_COMPUTER_USE", "isolated");
    expect(nativeDesktopBrowserHeadless(scoped, platform)).toBe(false);
    expect(
      nativeDesktopBrowserHeadless(
        context({ sandbox: { type: "linux", execute: vi.fn() } }),
        platform,
      ),
    ).toBeUndefined();
  });

  it("keeps standalone file-tool contexts usable without granting desktop access", () => {
    const fileContext = context({ session: undefined });
    vi.stubEnv("APEX_COMPUTER_USE", "1");
    expect(LocalBackends(fileContext).desktop).toBeUndefined();
  });

  it("requires a dedicated desktop for local runs with an engagement scope", () => {
    const scoped = { target: "https://example.test" };
    vi.stubEnv("APEX_COMPUTER_USE", "1");
    expect(createToolsForNames(context(scoped), ["computer_use"])).toEqual({});
    vi.stubEnv("APEX_COMPUTER_USE", "isolated");
    expect(
      createToolsForNames(context(scoped), ["computer_use"]),
    ).toHaveProperty("computer_use");
  });

  it("validates the action and only gives screenshot bytes to an image-capable model", async () => {
    const image = Buffer.from("image fixture");
    const perform = vi.fn().mockResolvedValue({
      action: "screenshot",
      image,
      width: 640,
      height: 480,
    });
    const ctx = context({ model: "claude-sonnet-4-5" });
    ctx.backends = { ...LocalBackends(ctx), desktop: { perform } };
    const desktop = computerUse(ctx);
    const options = { toolCallId: "fixture", messages: [], context: {} };
    const invalid = await desktop.execute?.(
      { action: "click", x: 800 },
      options,
    );
    expect(invalid).toMatchObject({ success: false, action: "click" });
    expect(perform).not.toHaveBeenCalled();
    const output = await desktop.execute?.({ action: "screenshot" }, options);
    expect(perform).toHaveBeenCalledWith({ action: "screenshot" }, undefined);
    if (!output || !("success" in output))
      throw new Error("Expected a tool result.");
    expect(output).toEqual({
      success: true,
      action: "screenshot",
      width: 640,
      height: 480,
    });
    expect(
      await desktop.toModelOutput?.({
        toolCallId: options.toolCallId,
        input: { action: "screenshot" },
        output,
      }),
    ).toEqual({
      type: "content",
      value: [
        {
          type: "image-data",
          data: image.toString("base64"),
          mediaType: "image/png",
        },
      ],
    });
  });

  it.each([
    "global.zai.glm-5.4",
    "us.zai.glm-5.4",
  ])("returns image-data for a screenshot on Bedrock multimodal model %s", async (model) => {
    const image = Buffer.from("image fixture");
    const perform = vi.fn().mockResolvedValue({
      action: "screenshot",
      image,
      width: 1280,
      height: 720,
    });
    const ctx = context({ model });
    ctx.backends = { ...LocalBackends(ctx), desktop: { perform } };
    const desktop = computerUse(ctx);
    const options = { toolCallId: "bedrock-glm", context: {}, messages: [] };
    const output = await desktop.execute?.({ action: "screenshot" }, options);
    expect(output).toEqual({
      success: true,
      action: "screenshot",
      width: 1280,
      height: 720,
    });
    const modelOutput = await desktop.toModelOutput?.({
      toolCallId: options.toolCallId,
      input: { action: "screenshot" },
      output: output as never,
    });
    expect(modelOutput).toEqual({
      type: "content",
      value: [
        {
          type: "image-data",
          data: image.toString("base64"),
          mediaType: "image/png",
        },
      ],
    });
  });

  it.each([
    "global.zai.glm-5.3",
    "z-ai/glm-5.3",
    "concentrate:glm-5.3",
    undefined,
  ])("returns text instead of image-data for a screenshot on model %s", async (model) => {
    const image = Buffer.from("image fixture");
    const perform = vi.fn().mockResolvedValue({
      action: "screenshot",
      image,
      width: 1280,
      height: 720,
    });
    const ctx = context({ model });
    ctx.backends = { ...LocalBackends(ctx), desktop: { perform } };
    const desktop = computerUse(ctx);
    const options = { toolCallId: "text-only", context: {}, messages: [] };
    const output = await desktop.execute?.({ action: "screenshot" }, options);
    expect(output).toMatchObject({
      success: true,
      action: "screenshot",
      width: 1280,
      height: 720,
      note: expect.stringContaining("does not support image input"),
    });
    const modelOutput = await desktop.toModelOutput?.({
      toolCallId: options.toolCallId,
      input: { action: "screenshot" },
      output: output as never,
    });
    expect(modelOutput).toEqual({
      type: "text",
      value: JSON.stringify(output),
    });
  });

  it.skipIf(process.platform !== "linux")(
    "requires an assigned local X display on Linux",
    () => {
      vi.stubEnv("APEX_COMPUTER_USE", "1");
      vi.stubEnv("DISPLAY", ":0");
      expect(createToolsForNames(context(), ["computer_use"])).toHaveProperty(
        "computer_use",
      );
      expect(
        createToolsForNames(context({ display: "remote:12" }), [
          "computer_use",
        ]),
      ).toEqual({});
    },
  );
});

it.skipIf(process.platform !== "darwin")(
  "typechecks the macOS input and capture helper against CoreGraphics",
  () => {
    const result = spawnSync("/usr/bin/swiftc", ["-typecheck", "-"], {
      input: MAC_DESKTOP_SCRIPT,
      encoding: "utf8",
      timeout: 60_000,
    });
    expect(result.status, result.error?.message ?? result.stderr).toBe(0);
  },
  65_000,
);

it.skipIf(process.platform !== "win32")(
  "compiles the Win32 interop on Windows and checks the SendInput ABI layout",
  async () => {
    const script = `
$ErrorActionPreference = 'Stop'
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($env:APEX_TEST_DESKTOP_SCRIPT, [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
${WINDOWS_DESKTOP_INTEROP}
$inputType = [ApexDesktop].GetNestedType("Input", [Reflection.BindingFlags]::NonPublic)
$size = [Runtime.InteropServices.Marshal]::SizeOf([type]$inputType)
if ($size -ne $(if ([IntPtr]::Size -eq 8) { 40 } else { 28 })) {
  throw "Unexpected INPUT size: $size"
}
`;
    await run(
      "powershell.exe",
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(script, "utf16le").toString("base64"),
      ],
      {
        env: {
          ...process.env,
          APEX_TEST_DESKTOP_SCRIPT: WINDOWS_DESKTOP_SCRIPT,
        },
      },
    );
  },
  30_000,
);
