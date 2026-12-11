import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { z } from "zod";
import type { ToolContext } from "../../agents/offSecAgent/tools/types";
import {
  MAC_DESKTOP_SCRIPT,
  MAX_SCREENSHOT_EDGE,
  WINDOWS_DESKTOP_SCRIPT,
} from "./desktopNative";

const coordinate = z.number().int().min(0).max(1000);
const button = z.enum(["left", "middle", "right"]);
const modifier = z.enum(["Control", "Alt", "Shift", "Meta"]);
const namedKey = z.enum([
  "Enter",
  "Escape",
  "Tab",
  "Space",
  "Backspace",
  "Delete",
  "Home",
  "End",
  "PageUp",
  "PageDown",
  "Left",
  "Up",
  "Right",
  "Down",
]);

const key = z.union([namedKey, z.string().regex(/^[a-z0-9]$/)]);
const modifiers = z.array(modifier).max(4);
const text = z
  .string()
  .min(1)
  .max(1000)
  .refine((text) => !/\p{Cc}/u.test(text), "Use press for control keys.");
const direction = z.enum(["up", "down"]);
const lines = z.number().int().min(1).max(12);

export const desktopInput = z.strictObject({
  action: z.enum(["screenshot", "click", "press", "type", "scroll"]),
  x: coordinate
    .optional()
    .describe("Horizontal screenshot coordinate for click, from 0 to 1000."),
  y: coordinate
    .optional()
    .describe("Vertical screenshot coordinate for click, from 0 to 1000."),
  button: button
    .optional()
    .describe("Mouse button for click. Defaults to left."),
  key: key
    .optional()
    .describe("Key for press. Use lowercase letters and named keys."),
  modifiers: modifiers
    .optional()
    .describe("Modifiers to hold during press. Meta is Command on macOS."),
  text: text.optional().describe("Literal text for type."),
  direction: direction.optional().describe("Direction for scroll."),
  lines: lines.optional().describe("Number of lines for scroll."),
});

export const desktopAction = z.discriminatedUnion("action", [
  z.strictObject({ action: z.literal("screenshot") }),
  z.strictObject({
    action: z.literal("click"),
    x: coordinate,
    y: coordinate,
    button: button.optional(),
  }),
  z.strictObject({
    action: z.literal("press"),
    key,
    modifiers: modifiers.optional(),
  }),
  z.strictObject({ action: z.literal("type"), text }),
  z.strictObject({ action: z.literal("scroll"), direction, lines }),
]);

export type DesktopAction = z.infer<typeof desktopAction>;

export type DesktopResult =
  | { action: "screenshot"; image: Buffer; width: number; height: number }
  | { action: Exclude<DesktopAction["action"], "screenshot"> };

export interface DesktopBackend {
  perform(action: DesktopAction, signal?: AbortSignal): Promise<DesktopResult>;
}

const runFile = promisify(execFile);
const MAX_PNG_BYTES = 5 * 1024 * 1024;
const MAX_CAPTURE_BYTES = Math.ceil(MAX_PNG_BYTES / 3) * 4;
const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const pendingActions = new Map<string, Promise<void>>();
const X_BUTTON = { left: "1", middle: "2", right: "3" };
const X_KEYS: Record<string, string> = {
  Enter: "Return",
  Escape: "Escape",
  Tab: "Tab",
  Space: "space",
  Backspace: "BackSpace",
  Delete: "Delete",
  Home: "Home",
  End: "End",
  PageUp: "Page_Up",
  PageDown: "Page_Down",
  Left: "Left",
  Up: "Up",
  Right: "Right",
  Down: "Down",
  Meta: "Super",
};

async function run(
  program: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  signal?: AbortSignal,
): Promise<Buffer> {
  try {
    const { stdout } = await runFile(program, args, {
      env,
      signal,
      timeout: 15_000,
      maxBuffer: MAX_CAPTURE_BYTES,
      encoding: "buffer",
      windowsHide: true,
    });
    return stdout;
  } catch (error) {
    signal?.throwIfAborted();
    const code = (error as NodeJS.ErrnoException).code;
    if (program === "/usr/bin/swift") {
      if (Number(code) === 20)
        throw new Error(
          "Grant the launching app macOS Screen Recording access.",
        );
      if (Number(code) === 21)
        throw new Error("Grant the launching app macOS Accessibility access.");
    }
    if (code === "ENOENT")
      throw new Error(`Desktop helper ${program} is missing.`);
    // execFile errors can include command arguments or typed text.
    throw new Error(
      `Desktop helper ${program} failed (${code ?? "timeout or disconnected desktop"}). Check the interactive session and its permissions.`,
    );
  }
}

async function onLinux(
  action: DesktopAction,
  display: string,
  signal?: AbortSignal,
): Promise<Buffer | undefined> {
  const env = { ...process.env, DISPLAY: display };
  const input = (args: string[]) => run("xdotool", args, env, signal);
  switch (action.action) {
    case "screenshot":
      return run(
        "import",
        [
          "-window",
          "root",
          "-resize",
          `${MAX_SCREENSHOT_EDGE}x${MAX_SCREENSHOT_EDGE}>`,
          "png:-",
        ],
        env,
        signal,
      );
    case "click": {
      const geometry = (await input(["getdisplaygeometry"])).toString().trim();
      const match = /^(\d+) (\d+)$/.exec(geometry);
      if (!match)
        throw new Error(`Cannot read dimensions of X display ${display}.`);
      const x = Math.round((action.x * (Number(match[1]) - 1)) / 1000);
      const y = Math.round((action.y * (Number(match[2]) - 1)) / 1000);
      await input([
        "mousemove",
        String(x),
        String(y),
        "click",
        X_BUTTON[action.button ?? "left"],
      ]);
      break;
    }
    case "press":
      await input([
        "key",
        "--clearmodifiers",
        [...new Set(action.modifiers), action.key]
          .map((key) => X_KEYS[key] ?? key)
          .join("+"),
      ]);
      break;
    case "type":
      await input(["type", "--clearmodifiers", "--", action.text]);
      break;
    case "scroll":
      await input([
        "click",
        "--repeat",
        String(action.lines),
        action.direction === "up" ? "4" : "5",
      ]);
  }
}

async function onMac(
  action: DesktopAction,
  signal?: AbortSignal,
): Promise<Buffer | undefined> {
  await run(
    "/usr/bin/swift",
    ["-e", MAC_DESKTOP_SCRIPT],
    {
      ...process.env,
      APEX_DESKTOP_ACTION: JSON.stringify(action),
    },
    signal,
  );
  if (action.action !== "screenshot") return;
  const directory = await mkdtemp(join(tmpdir(), "apex-desktop-"));
  try {
    const file = join(directory, "screen.png");
    await run(
      "/usr/sbin/screencapture",
      ["-x", "-D", "1", "-t", "png", file],
      process.env,
      signal,
    );
    await run(
      "/usr/bin/sips",
      ["-Z", String(MAX_SCREENSHOT_EDGE), file],
      process.env,
      signal,
    );
    return await readFile(file);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

const encodedWindowsScript = Buffer.from(
  WINDOWS_DESKTOP_SCRIPT,
  "utf16le",
).toString("base64");

async function onWindows(
  action: DesktopAction,
  signal?: AbortSignal,
): Promise<Buffer | undefined> {
  const output = await run(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-EncodedCommand", encodedWindowsScript],
    {
      ...process.env,
      APEX_DESKTOP_ACTION: JSON.stringify(action),
    },
    signal,
  );
  if (action.action === "screenshot")
    return Buffer.from(output.toString().trim(), "base64");
}

/** Scoped sessions need a host-configured dedicated desktop and restricted egress. */
export function allowsLocalDesktop(
  ctx: Pick<ToolContext, "sandbox" | "backends" | "target" | "session">,
): boolean {
  const mode = process.env.APEX_COMPUTER_USE;
  if (mode !== "1" && mode !== "isolated") return false;
  if (ctx.sandbox || ctx.backends || !ctx.session) return false;
  if (mode === "isolated") return true;
  const scoped = Boolean(
    ctx.target ||
      ctx.session.targets?.length ||
      ctx.session.config?.scopeConstraints,
  );
  return !scoped;
}

export function nativeDesktopBrowserHeadless(
  ctx: Parameters<typeof allowsLocalDesktop>[0],
  platform = process.platform,
): false | undefined {
  if (
    (platform === "darwin" || platform === "win32") &&
    allowsLocalDesktop(ctx)
  )
    return false;
}

export function createLocalDesktop(
  display?: string,
): DesktopBackend | undefined {
  const platform = process.platform;
  if (platform !== "linux" && platform !== "darwin" && platform !== "win32")
    return;
  const xDisplay = display ?? process.env.DISPLAY;
  if (platform === "linux" && !xDisplay?.match(/^:\d+(?:\.\d+)?$/)) return;

  const desktopId = platform === "linux" ? xDisplay : platform;
  if (!desktopId) throw new Error("A local X display is required.");
  return {
    async perform(action, signal) {
      const result = (pendingActions.get(desktopId) ?? Promise.resolve()).then(
        async () => {
          signal?.throwIfAborted();
          const capture =
            platform === "darwin"
              ? await onMac(action, signal)
              : platform === "win32"
                ? await onWindows(action, signal)
                : await onLinux(action, desktopId, signal);
          return desktopResult(action, capture);
        },
      );
      const settled = result.then(
        () => {},
        () => {},
      );
      pendingActions.set(desktopId, settled);
      try {
        return await result;
      } finally {
        if (pendingActions.get(desktopId) === settled)
          pendingActions.delete(desktopId);
      }
    },
  };
}

function desktopResult(action: DesktopAction, capture?: Buffer): DesktopResult {
  if (action.action !== "screenshot") return { action: action.action };
  if (
    !capture ||
    capture.length < 33 ||
    capture.length > MAX_PNG_BYTES ||
    !capture.subarray(0, 8).equals(PNG_SIGNATURE) ||
    capture.readUInt32BE(8) !== 13 ||
    capture.toString("ascii", 12, 16) !== "IHDR"
  ) {
    throw new Error("Desktop capture must return a PNG under 5 MiB.");
  }
  const width = capture.readUInt32BE(16);
  const height = capture.readUInt32BE(20);
  if (
    Math.min(width, height) === 0 ||
    Math.max(width, height) > MAX_SCREENSHOT_EDGE
  ) {
    throw new Error("Desktop capture returned invalid dimensions.");
  }
  return { action: "screenshot", image: capture, width, height };
}
