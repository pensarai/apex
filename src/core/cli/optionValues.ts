// The CLI's options that take the next argument as their value. That argument
// (a prompt, say) is data, never a flag.
const OPTIONS_WITH_VALUES = new Set([
  "-p",
  "--prompt",
  "-s",
  "--system",
  "--target",
  "--cwd",
  "--mode",
  "--threat-model",
  "--objective",
  "--header",
  "--headers-from",
  "--model",
  "--model-provider",
  "--effort",
  "--log-level",
  "--output",
  "-o",
  "--native-rollout-evidence",
  "--resume",
]);

/**
 * The indexes of `argv` entries that are the value of the option before them.
 * Read left to right, so a value that looks like an option takes no value of
 * its own. `--log-level` never takes a value that starts with "-".
 */
export function optionValueIndexes(argv: readonly string[]): Set<number> {
  const values = new Set<number>();
  for (let i = 0; i < argv.length - 1; i++) {
    const arg = argv[i]!;
    if (!OPTIONS_WITH_VALUES.has(arg)) continue;
    if (arg === "--log-level" && argv[i + 1]!.startsWith("-")) continue;
    values.add(++i);
  }
  return values;
}
