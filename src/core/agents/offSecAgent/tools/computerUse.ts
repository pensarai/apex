import { tool } from "ai";
import { modelSupportsToolResultImages } from "../../../ai";
import { desktopAction, desktopInput } from "../../../tools/backends/desktop";
import { resolveBackends } from "../../../tools/backends/resolve";
import type { ToolContext } from "./types";

const TEXT_ONLY_SCREENSHOT_NOTE =
  "Current model does not support image input in tool results; the screenshot cannot be viewed. Use DOM tools such as browser_snapshot or browser_evaluate instead.";

export function hasDesktop(ctx: ToolContext): boolean {
  return resolveBackends(ctx).desktop !== undefined;
}

export function computerUse(ctx: ToolContext) {
  const desktop = resolveBackends(ctx).desktop;
  if (!desktop) throw new Error("Computer use requires a desktop backend.");

  const acceptsImages = Boolean(
    ctx.model && modelSupportsToolResultImages(ctx.model),
  );
  const screenshots = new Map<string, Buffer>();
  return tool({
    description:
      "Operate the assigned desktop for native dialogs and apps. Take a screenshot first and after each UI change. Click coordinates range from 0 to 1000 along each screenshot axis. Type enters literal text, and press sends keys and shortcuts. Use credential-aware browser tools for stored secrets. Use within the authorized engagement.",
    inputSchema: desktopInput,
    execute: async (input, { toolCallId, abortSignal }) => {
      const parsed = desktopAction.safeParse(input);
      if (!parsed.success) {
        return {
          success: false,
          action: input.action,
          error: parsed.error.message,
        };
      }
      const action = parsed.data;
      try {
        const result = await desktop.perform(
          action,
          abortSignal ?? ctx.abortSignal,
        );
        if (result.action !== "screenshot")
          return { success: true, action: result.action };
        if (!acceptsImages) {
          return {
            success: true,
            action: result.action,
            width: result.width,
            height: result.height,
            note: TEXT_ONLY_SCREENSHOT_NOTE,
          };
        }
        if (screenshots.size >= 4) {
          const oldest = screenshots.keys().next();
          if (!oldest.done) screenshots.delete(oldest.value);
        }
        screenshots.set(toolCallId, result.image);
        return {
          success: true,
          action: result.action,
          width: result.width,
          height: result.height,
        };
      } catch (error) {
        return {
          success: false,
          action: action.action,
          error: error instanceof Error ? error.message : String(error),
        };
      }
    },
    toModelOutput: ({ toolCallId, output }) => {
      const image = acceptsImages ? screenshots.get(toolCallId) : undefined;
      if (image) {
        return {
          type: "content",
          value: [
            {
              type: "image-data",
              data: image.toString("base64"),
              mediaType: "image/png",
            },
          ],
        };
      }
      return { type: "text", value: JSON.stringify(output) };
    },
  });
}
