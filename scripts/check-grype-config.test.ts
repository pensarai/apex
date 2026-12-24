import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkGrypeConfig } from "./check-grype-config";

const config = (...entries: string[]) => `ignore:\n${entries.join("")}`;

const pathRule = (reason: string) =>
  `  - package:\n      location: /usr/bin/tool\n    reason: '${reason}'\n`;

const vulnRule = (reason: string, pkg = "      name: tool\n") =>
  `  - vulnerability: GHSA-aaaa-bbbb-cccc\n    package:\n${pkg}    reason: '${reason}'\n`;

const NO_UPSTREAM_FIX =
  "no-upstream-fix: tool 1.2.3 is the newest release; fixed in lib 1.4.0, arrives with tool 1.3.0; revisit by 2026-12-20.";

const NO_FIX =
  "no-fix: no release of lib fixes it; only the CLI uses the parser, on our own files. Revisit by 2026-12-20.";

const RELEASE_AGE_WAIT =
  "release-age-wait: fixed in lib 1.4.0, published 2026-11-28; clears the wait on 2026-12-05.";

describe("checkGrypeConfig", () => {
  it("accepts the committed baseline", () => {
    const text = readFileSync(join(__dirname, "..", ".grype.yaml"), "utf8");
    expect(checkGrypeConfig(text, "1970-01-01")).toEqual([]);
  });

  it("accepts a path rule for the two categories that may accept a whole path", () => {
    expect(
      checkGrypeConfig(
        config(
          pathRule("offensive-tool: shipped on purpose."),
          pathRule("build-tool: never reads untrusted input."),
        ),
      ),
    ).toEqual([]);
  });

  it("rejects a path rule for the per-vulnerability categories", () => {
    for (const reason of [
      "false-positive: wrong version matched.",
      NO_UPSTREAM_FIX,
      NO_FIX,
      RELEASE_AGE_WAIT,
    ])
      expect(
        checkGrypeConfig(config(pathRule(reason)), "2026-12-01"),
      ).toContainEqual(
        expect.stringContaining("only `offensive-tool` and `build-tool` may"),
      );
  });

  it("accepts a release-age-wait entry until the day its fix clears the wait", () => {
    for (const today of ["2026-12-01", "2026-12-05"])
      expect(
        checkGrypeConfig(config(vulnRule(RELEASE_AGE_WAIT)), today),
      ).toEqual([]);
  });

  it("fails a release-age-wait entry once its date has passed", () => {
    expect(
      checkGrypeConfig(config(vulnRule(RELEASE_AGE_WAIT)), "2026-12-06"),
    ).toEqual([
      "ignore[0] waited for a release that cleared the wait on 2026-12-05; land the upgrade and remove the entry",
    ]);
  });

  it("requires a release-age-wait reason to name the fixed version and a real date", () => {
    for (const reason of [
      "release-age-wait: published 2026-11-28; clears the wait on 2026-12-05.",
      "release-age-wait: fixed in lib 1.4.0, published 2026-11-28.",
      "release-age-wait: fixed in lib 1.4.0; clears the wait on 2026-13-05.",
      "release-age-wait: fixed in lib 1.4.0; clears the wait on 2026-02-30.",
    ])
      expect(checkGrypeConfig(config(vulnRule(reason)), "2026-12-01")).toEqual([
        expect.stringContaining("the date it clears the release-age wait"),
      ]);
  });

  it("rejects a missing reason, an unknown category or a bare category", () => {
    for (const reason of [
      "",
      "accepted",
      "not-reachable: unused code.",
      "offensive-tool:",
    ])
      expect(checkGrypeConfig(config(vulnRule(reason)))).toEqual([
        expect.stringContaining(".reason must start with one of"),
      ]);
  });

  it("requires a no-upstream-fix reason to name the fixed version and the release that brings it", () => {
    expect(
      checkGrypeConfig(config(vulnRule(NO_UPSTREAM_FIX)), "2026-12-01"),
    ).toEqual([]);
    for (const reason of [
      "no-upstream-fix: tool 1.2.3 is the newest release; arrives with tool 1.3.0; revisit by 2026-12-20.",
      "no-upstream-fix: fixed in lib 1.4.0, which no release ships yet; revisit by 2026-12-20.",
      "no-upstream-fix: fixed in lib soon, arrives with tool 1.3.0; revisit by 2026-12-20.",
    ])
      expect(checkGrypeConfig(config(vulnRule(reason)), "2026-12-01")).toEqual([
        expect.stringContaining("must name the fixed version"),
      ]);
  });

  it("requires a no-upstream-fix reason to carry a real revisit date", () => {
    for (const reason of [
      "no-upstream-fix: fixed in lib 1.4.0, arrives with tool 1.3.0.",
      "no-upstream-fix: fixed in lib 1.4.0, arrives with tool 1.3.0; revisit by 2026-02-30.",
    ])
      expect(checkGrypeConfig(config(vulnRule(reason)), "2026-12-01")).toEqual([
        'ignore[0].reason must say when to check again for a fix ("revisit by YYYY-MM-DD")',
      ]);
  });

  it("accepts a no-upstream-fix or no-fix entry through its revisit date, and fails it after", () => {
    for (const reason of [NO_UPSTREAM_FIX, NO_FIX]) {
      for (const today of ["2026-12-01", "2026-12-20"])
        expect(checkGrypeConfig(config(vulnRule(reason)), today)).toEqual([]);
      expect(checkGrypeConfig(config(vulnRule(reason)), "2026-12-21")).toEqual([
        "ignore[0] was due for a revisit on 2026-12-20; check for a fix, then upgrade and remove the entry or set a new revisit date",
      ]);
    }
  });

  it("requires a no-fix entry to carry a revisit date", () => {
    expect(
      checkGrypeConfig(
        config(
          vulnRule("no-fix: only the CLI uses the parser, on our own files."),
        ),
        "2026-12-01",
      ),
    ).toEqual([
      'ignore[0].reason must say when to check again for a fix ("revisit by YYYY-MM-DD")',
    ]);
  });

  it("accepts a Debian fixed version with an epoch in both version-naming categories", () => {
    for (const reason of [
      "no-upstream-fix: fixed in ffmpeg 7:5.1.9-0+deb12u1, arrives with a Debian point release; revisit by 2026-12-20.",
      "release-age-wait: fixed in ffmpeg 7:5.1.9-0+deb12u1; clears the wait on 2026-12-05.",
    ])
      expect(checkGrypeConfig(config(vulnRule(reason)), "2026-12-01")).toEqual(
        [],
      );
  });

  it("requires every entry to be scoped to a package", () => {
    expect(
      checkGrypeConfig(
        config(
          `  - vulnerability: CVE-2026-1\n    reason: 'false-positive: wrong match.'\n`,
        ),
      ),
    ).toEqual([expect.stringContaining("needs a `package`")]);
  });

  it("rejects keys Grype would read that this format does not allow", () => {
    expect(
      checkGrypeConfig(
        `fail-on-severity: high\n${config(
          vulnRule(
            "false-positive: wrong match.",
            "      name: tool\n      upstream-name: x\n",
          ).replace("    reason", "    fix-state: wont-fix\n    reason"),
        )}`,
      ),
    ).toEqual([
      "unexpected top-level key `fail-on-severity`; only `ignore` is read",
      "ignore[0] has unexpected key `fix-state`",
      "ignore[0].package has unexpected key `upstream-name`",
    ]);
  });

  it("rejects a file without an ignore list", () => {
    expect(checkGrypeConfig("ignore: {}\n")).toEqual([
      "the file must be a mapping with an `ignore` list",
    ]);
  });
});
