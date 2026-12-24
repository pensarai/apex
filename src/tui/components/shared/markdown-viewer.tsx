/**
 * Shared markdown content viewer with themed syntax highlighting.
 *
 * Content-only component — does not manage its own overlay or positioning.
 * Callers wrap it in <Dialog>, a custom overlay, or any other container.
 */

import {
  type CodeRenderable,
  type MarkdownBlock,
  type Renderable,
  type RenderNodeContext,
  SyntaxStyle,
} from "@opentui/core";
import { useRenderer } from "@opentui/react";
import { useCallback, useMemo } from "react";
import { useTheme } from "../../theme";

/**
 * Shared markdown SyntaxStyle derived from theme colors.
 */
export function useMarkdownSyntaxStyle() {
  const { colors } = useTheme();
  const renderer = useRenderer();
  return useMemo(
    () =>
      SyntaxStyle.fromStyles(
        {
          default: { fg: colors.text },
          "markup.heading": { fg: colors.markdownHeading, bold: true },
          "markup.strong": { fg: colors.markdownStrong, bold: true },
          "markup.italic": { fg: colors.markdownEmph, italic: true },
          "markup.raw": { fg: colors.markdownCode },
          "markup.raw.block": { fg: colors.markdownCode },
          "markup.link": { fg: colors.markdownLink },
          "markup.link.url": { fg: colors.markdownLink, dim: true },
          "markup.link.label": { fg: colors.markdownLink, underline: true },
          "markup.strikethrough": { fg: colors.textMuted, dim: true },
          "markup.list": { fg: colors.primary },
          "markup.quote": { fg: colors.textMuted, italic: true },
          "punctuation.special": { fg: colors.border },
        },
        renderer.nativeScene,
      ),
    [colors, renderer],
  );
}

/**
 * Shared renderBlock override for code blocks — sets theme-aware fg color.
 * Without this, CodeRenderable defaults to white text (opentui default),
 * which is invisible on light backgrounds.
 */
export function useMarkdownRenderBlock() {
  const { colors } = useTheme();
  return useCallback(
    (
      block: MarkdownBlock,
      ctx: RenderNodeContext,
    ): Renderable | undefined | null => {
      if (block.kind === "code") {
        const renderable = ctx.defaultRender();
        if (renderable) {
          (renderable as CodeRenderable).fg = colors.markdownCode;
        }
        return renderable;
      }
      return undefined;
    },
    [colors.markdownCode],
  );
}
