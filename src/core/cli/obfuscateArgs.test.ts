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
    [
      ["--resume", "-O", "ses_1"],
      ["--resume", "ses_1"],
    ],
    [
      ["pentest", "--mode", "--obfuscate", "exfil"],
      ["pentest", "--mode", "exfil"],
    ],
  ])("strips a real flag from %j", (argv, rest) => {
    expect(stripObfuscateFlags(argv)).toBe(true);
    expect(argv).toEqual(rest);
  });

  it("leaves another option's value alone", () => {
    const prompt = ["-p", "--obfuscate", "--target", "x"];
    expect(stripObfuscateFlags(prompt)).toBe(false);
    expect(prompt).toEqual(["-p", "--obfuscate", "--target", "x"]);

    const objective = ["--objective", "-O", "--redact"];
    expect(stripObfuscateFlags(objective)).toBe(true);
    expect(objective).toEqual(["--objective", "-O"]);
  });

  it("reports no flag and leaves argv intact", () => {
    const argv = ["pentest", "--target", "x"];
    expect(stripObfuscateFlags(argv)).toBe(false);
    expect(argv).toEqual(["pentest", "--target", "x"]);
  });
});
