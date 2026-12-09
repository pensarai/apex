// The CLI's options that take the next argument as their value, whatever it
// looks like. That argument (a prompt, say) is data, never a flag.
const OPTIONS_WITH_VALUES = new Set([
  "-p",
  "--prompt",
  "-s",
  "--system",
  "--target",
  "--cwd",
  "--threat-model",
  "--objective",
  "--header",
  "--headers-from",
  "--output",
  "-o",
  "--native-rollout-evidence",
]);

// Options whose value is an ID or a level, which never starts with "-": an
// argument there that does is a flag, as their own parsers read it.
const OPTIONS_WITH_PLAIN_VALUES = new Set([
  "--mode",
  "--model",
  "--model-provider",
  "--effort",
  "--log-level",
  "--resume",
]);

/**
 * The indexes of `argv` entries that are the value of the option before them.
 * Read left to right, so a value that looks like an option takes no value of
 * its own.
 */
export function optionValueIndexes(argv: readonly string[]): Set<number> {
  const values = new Set<number>();
  for (let i = 0; i < argv.length - 1; i++) {
    const arg = argv[i]!;
    if (
      OPTIONS_WITH_VALUES.has(arg) ||
      (OPTIONS_WITH_PLAIN_VALUES.has(arg) && !argv[i + 1]!.startsWith("-"))
    ) {
      values.add(++i);
    }
  }
  return values;
}
