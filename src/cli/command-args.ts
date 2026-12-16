import { parseArgs } from "node:util";

type OptionSpecs = Record<string, { type: "string" | "boolean" }>;

type OptionValues<O extends OptionSpecs> = {
  [K in keyof O]?: O[K]["type"] extends "boolean" ? boolean : string;
};

/** A command line the command cannot act on unambiguously; `usage` is printed with it. */
export class UsageError extends Error {
  constructor(
    message: string,
    readonly usage: string,
  ) {
    super(message);
  }
}

/**
 * Parse a subcommand's arguments, refusing anything ambiguous: an unknown flag,
 * a flag given twice, a string flag with no or an empty value, a boolean flag
 * with a value, or more than `maxPositionals` positionals. Each error names the
 * offending flag or argument.
 */
export function parseCommandArgs<const O extends OptionSpecs>(
  args: string[],
  spec: { options: O; maxPositionals: number; usage: string },
): { values: OptionValues<O>; positionals: string[] } {
  const { values, positionals, tokens } = parseArgs({
    args,
    options: spec.options,
    allowPositionals: true,
    strict: false,
    tokens: true,
  });
  const fail = (message: string) => {
    throw new UsageError(message, spec.usage);
  };
  const seen = new Set<string>();
  for (const token of tokens) {
    if (token.kind !== "option") continue;
    const flag = token.rawName;
    const option = spec.options[token.name];
    if (!option) fail(`unknown option ${flag}`);
    if (seen.has(token.name)) fail(`${flag} is given more than once`);
    seen.add(token.name);
    if (option?.type === "boolean") {
      if (token.value !== undefined) fail(`${flag} takes no value`);
    } else if (
      !token.value ||
      // A flag, `-x` or `--` after `--flag` means its value is missing; text such as `- item` or `-1` is a value.
      (!token.inlineValue &&
        /^(?:--(?:[A-Za-z]|$)|-[A-Za-z]$)/.test(token.value))
    ) {
      fail(`${flag} needs a value`);
    }
  }
  if (positionals.length > spec.maxPositionals) {
    fail(`unexpected argument "${positionals[spec.maxPositionals]}"`);
  }
  return { values: values as OptionValues<O>, positionals };
}
