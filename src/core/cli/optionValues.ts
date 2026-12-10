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

/**
 * Every value given to `option` in `argv`, classified as `optionValueIndexes`
 * does. Throws when `option` is followed by an argument that is not its value,
 * such as `--model --quiet`.
 */
export function readOptionValues(
  argv: readonly string[],
  option: string,
): string[] {
  const values = optionValueIndexes(argv);
  const found: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] !== option || values.has(i)) continue;
    if (values.has(i + 1)) found.push(argv[i + 1]!);
    else if (i + 1 < argv.length)
      throw new Error(`${option} requires a value, not ${argv[i + 1]}.`);
  }
  return found;
}

/** Whether `flag` is in `argv` as a flag, not as another option's value. */
export function flagIsSet(argv: readonly string[], flag: string): boolean {
  const values = optionValueIndexes(argv);
  return argv.some((arg, i) => arg === flag && !values.has(i));
}
