import { optionValueIndexes } from "./optionValues";

const OBFUSCATE_FLAGS = new Set(["--obfuscate", "--redact", "-O"]);

/**
 * Strip `--obfuscate` (or `--redact`, `-O`) from `argv` in place, wherever it
 * appears, and report whether it was given. Another option's value
 * (`-p --obfuscate`) is left alone.
 */
export function stripObfuscateFlags(argv: string[]): boolean {
  const optionValues = optionValueIndexes(argv);
  let requested = false;
  for (let i = argv.length - 1; i >= 0; i--) {
    if (OBFUSCATE_FLAGS.has(argv[i]!) && !optionValues.has(i)) {
      requested = true;
      argv.splice(i, 1);
    }
  }
  return requested;
}
