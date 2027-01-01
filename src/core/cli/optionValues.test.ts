import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  flagIsSet,
  optionValueIndexes,
  readOptionValues,
} from "./optionValues";

describe("optionValueIndexes", () => {
  it("marks the argument after an option that takes any value", () => {
    expect(optionValueIndexes(["-p", "--quiet", "--verbose"])).toEqual(
      new Set([1]),
    );
    expect(optionValueIndexes(["pentest", "--objective", "-O"])).toEqual(
      new Set([2]),
    );
  });

  it("reads left to right, so a value never takes a value of its own", () => {
    expect(optionValueIndexes(["-p", "--model", "--quiet"])).toEqual(
      new Set([1]),
    );
  });

  it.each([
    "--mode",
    "--model",
    "--model-provider",
    "--effort",
    "--log-level",
    "--resume",
  ])("gives %s, an ID or level, no value that starts with -", (option) => {
    expect(optionValueIndexes([option, "--verbose"])).toEqual(new Set());
    expect(optionValueIndexes([option, "x"])).toEqual(new Set([1]));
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
      expect(optionValueIndexes([option, "value"]), option).toEqual(
        new Set([1]),
      );
    }
  });
});

describe("readOptionValues", () => {
  it("reads values where optionValueIndexes puts them", () => {
    expect(
      readOptionValues(
        ["--header", "a: 1", "-p", "--header", "--header", "b: 2"],
        "--header",
      ),
    ).toEqual(["a: 1", "b: 2"]);
    expect(
      readOptionValues(["-p", "--model", "--model", "m"], "--model"),
    ).toEqual(["m"]);
    expect(readOptionValues(["pentest", "--target", "x"], "--model")).toEqual(
      [],
    );
    expect(readOptionValues(["pentest", "--model"], "--model")).toEqual([]);
  });

  it.each([
    ["--model", "--mcp-config"],
    ["--mode", "--obfuscate"],
    ["--model-provider", "--quiet"],
  ])("refuses %s followed by the flag %s", (option, flag) => {
    expect(() =>
      readOptionValues(["pentest", option, flag, "cfg.json"], option),
    ).toThrow(`${option} requires a value, not ${flag}.`);
  });
});

describe("flagIsSet", () => {
  const source = readFileSync(
    fileURLToPath(new URL("../../cli.ts", import.meta.url)),
    "utf8",
  );
  const flags = [
    ...new Set(
      [...source.matchAll(/\bhasFlag\("([^"]+)"/g)].map((match) => match[1]!),
    ),
  ];

  it("finds the flags src/cli.ts checks", () => {
    expect(flags).toEqual(
      expect.arrayContaining(["--task-driven", "--no-global-headers", "-p"]),
    );
  });

  it.each(flags)("reads %s given as a prompt as the prompt", (flag) => {
    // Use a different option to carry the value so the option itself cannot match.
    for (const option of ["-p", "--prompt", "--objective"]) {
      if (option !== flag) {
        expect(
          flagIsSet(["pentest", option, flag, "--target", "x"], flag),
        ).toBe(false);
      }
    }
  });

  it.each(flags)("finds %s in every position it is a flag", (flag) => {
    expect(flagIsSet([flag], flag)).toBe(true);
    expect(flagIsSet(["pentest", flag, "--target", "x"], flag)).toBe(true);
    expect(flagIsSet(["pentest", "--target", "x", flag], flag)).toBe(true);
    expect(flagIsSet(["pentest", "--model", "m", flag], flag)).toBe(true);
    expect(flagIsSet(["pentest", "--mode", flag, "--target", "x"], flag)).toBe(
      true,
    );
    expect(flagIsSet(["--resume", flag], flag)).toBe(true);
  });

  it("reads `-p --task-driven` as the prompt --task-driven", () => {
    expect(flagIsSet(["-p", "--task-driven"], "--task-driven")).toBe(false);
  });

  it("finds a value-taking option that is not itself a value", () => {
    expect(flagIsSet(["-p", "-p"], "-p")).toBe(true);
    expect(flagIsSet(["pentest", "--prompt", "-p"], "-p")).toBe(false);
  });
});
