import { describe, expect, it } from "vitest";
import { stripObfuscateFlags } from "./obfuscateArgs";

describe("stripObfuscateFlags", () => {
  it.each([
    [["--obfuscate"], []],
    [
      ["--redact", "pentest", "--target", "x"],
      ["pentest", "--target", "x"],
    ],
    [
      ["pentest", "-O", "--target", "x"],
      ["pentest", "--target", "x"],
    ],
    [
      ["-p", "hi", "--obfuscate"],
      ["-p", "hi"],
    ],
    [["--log-level", "--obfuscate"], ["--log-level"]],
  ])("strips a real flag from %j", (argv, rest) => {
    expect(stripObfuscateFlags(argv)).toBe(true);
    expect(argv).toEqual(rest);
  });

  it("leaves another option's value alone", () => {
    const prompt = ["-p", "--obfuscate", "--target", "x"];
    expect(stripObfuscateFlags(prompt)).toBe(false);
    expect(prompt).toEqual(["-p", "--obfuscate", "--target", "x"]);

    const model = ["--model", "-O", "--redact"];
    expect(stripObfuscateFlags(model)).toBe(true);
    expect(model).toEqual(["--model", "-O"]);
  });

  it("reports no flag and leaves argv intact", () => {
    const argv = ["pentest", "--target", "x"];
    expect(stripObfuscateFlags(argv)).toBe(false);
    expect(argv).toEqual(["pentest", "--target", "x"]);
  });
});
