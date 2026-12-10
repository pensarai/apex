import { isConnectorToolName } from "../../../core/connectors";
import { maskSecret } from "../../../core/http/types";

/**
 * Masks the header and env values mcp.json configures wherever they appear in
 * a connector call's display, the way /headers shows a secret. Other tools'
 * calls pass through unchanged.
 */
export interface ConnectorMask {
  /**
   * `args` as the TUI shows them. While a call `streaming`, a string's end
   * that could be the start of a configured value is held back until the rest
   * arrives.
   */
  args(
    toolName: string,
    args: Record<string, unknown>,
    streaming?: boolean,
  ): Record<string, unknown>;
  /** A streamed preview, masked as one text so a multiline value is found. */
  lines(
    toolName: string,
    lines: string[] | undefined,
    streaming?: boolean,
  ): string[] | undefined;
}

/** `values` from `configuredValues`. */
export function createConnectorMask(values: readonly string[]): ConnectorMask {
  // A value inside a JSON document sent as a string appears escaped.
  const forms = [
    ...new Set(values.flatMap((value) => [value, escaped(value)])),
  ];
  const applies = (toolName: string) =>
    forms.length > 0 && isConnectorToolName(toolName);
  return {
    args(toolName, args, streaming = false) {
      if (!applies(toolName)) return args;
      const shown: Record<string, unknown> = {};
      for (const [name, value] of Object.entries(args)) {
        // Two names can mask alike: number the later ones rather than drop one.
        const masked = maskText(name, forms, streaming);
        let key = masked;
        for (let n = 2; Object.hasOwn(shown, key); n++)
          key = `${masked} (${n})`;
        // Defined, not assigned, so a "__proto__" argument stays an argument.
        Object.defineProperty(shown, key, {
          value: maskValue(value, forms, streaming),
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }
      return shown;
    },
    lines(toolName, lines, streaming = false) {
      if (!lines || !applies(toolName)) return lines;
      return maskText(lines.join("\n"), forms, streaming).split("\n");
    },
  };
}

export const noConnectorMask = createConnectorMask([]);

function escaped(value: string): string {
  return JSON.stringify(value).slice(1, -1);
}

function maskValue(
  value: unknown,
  forms: readonly string[],
  streaming: boolean,
): unknown {
  if (typeof value === "string") return maskText(value, forms, streaming);
  if (typeof value === "number") {
    const text = String(value);
    const masked = maskText(text, forms, streaming);
    return masked === text ? value : masked;
  }
  if (Array.isArray(value)) {
    return value.map((inner) => maskValue(inner, forms, streaming));
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value).map(([key, inner]) => [
      maskText(key, forms, streaming),
      maskValue(inner, forms, streaming),
    ]);
    // Two keys can mask alike: keep both as pairs rather than drop one.
    const names = new Set(entries.map(([key]) => key));
    return names.size < entries.length ? entries : Object.fromEntries(entries);
  }
  return value;
}

/**
 * Each stretch of `text` covered by one or more overlapping matches is masked
 * as a whole, so two values that overlap can't leave part of either shown.
 */
function maskText(
  text: string,
  forms: readonly string[],
  streaming: boolean,
): string {
  const ranges = mergedMatches(text, forms);
  let end = text.length;
  if (streaming) {
    end -= unfinishedTail(text, forms);
    // A match that reaches into the held-back tail is held back whole.
    for (const [start, stop] of ranges) {
      if (stop > end) end = Math.min(end, start);
    }
  }
  let out = "";
  let at = 0;
  for (const [start, stop] of ranges) {
    if (start >= end) break;
    out += text.slice(at, start) + maskSecret(text.slice(start, stop));
    at = stop;
  }
  return out + text.slice(at, end);
}

function mergedMatches(
  text: string,
  forms: readonly string[],
): [number, number][] {
  const found: [number, number][] = [];
  for (const form of forms) {
    for (
      let at = text.indexOf(form);
      at !== -1;
      at = text.indexOf(form, at + 1)
    ) {
      found.push([at, at + form.length]);
    }
  }
  found.sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const [start, stop] of found) {
    const last = merged.at(-1);
    if (last && start < last[1]) last[1] = Math.max(last[1], stop);
    else merged.push([start, stop]);
  }
  return merged;
}

/** The length of the longest end of `text` that begins some form. */
function unfinishedTail(text: string, forms: readonly string[]): number {
  let longest = 0;
  for (const form of forms) {
    for (let k = Math.min(text.length, form.length - 1); k > longest; k--) {
      if (text.endsWith(form.slice(0, k))) {
        longest = k;
        break;
      }
    }
  }
  return longest;
}
