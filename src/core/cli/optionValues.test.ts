import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { optionValueIndexes } from "./optionValues";

describe("optionValueIndexes", () => {
  it("marks the argument after an option that takes a value", () => {
    expect(optionValueIndexes(["-p", "--quiet", "--verbose"])).toEqual(
      new Set([1]),
    );
    expect(optionValueIndexes(["pentest", "--model", "--verbose"])).toEqual(
      new Set([2]),
    );
  });

  it("reads left to right, so a value never takes a value of its own", () => {
    expect(optionValueIndexes(["-p", "--model", "--quiet"])).toEqual(
      new Set([1]),
    );
  });

  it("gives --log-level no value that starts with -", () => {
    expect(optionValueIndexes(["--log-level", "--obfuscate"])).toEqual(
      new Set(),
    );
    expect(optionValueIndexes(["--log-level", "warn"])).toEqual(new Set([1]));
  });

  it("marks nothing for a trailing option or flags alone", () => {
    expect(optionValueIndexes(["--verbose", "pentest", "-p"])).toEqual(
      new Set(),
    );
  });

  it("covers every option the CLI reads a value for", () => {
    const source = readFileSync(
      fileURLToPath(new URL("../../cli.ts", import.meta.url)),
      "utf8",
    );
    const options = [
      ...source.matchAll(/\bget(?:Arg|ArgRequired|AllArgs)\("([^"]+)"/g),
    ].map((match) => match[1]!);
    expect(options).toEqual(expect.arrayContaining(["-p", "--objective"]));
    for (const option of new Set(options)) {
      expect(optionValueIndexes([option, "--quiet"]), option).toEqual(
        new Set([1]),
      );
    }
  });
});
