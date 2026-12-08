#!/usr/bin/env bun
/**
 * Fails when an accepted finding in .grype.yaml does not say why it is safe.
 *
 * Every `ignore` entry is scoped to a package and carries
 * `reason: "<category>: <why>"`. Only `offensive-tool` and `build-tool` may
 * accept a whole path (no `vulnerability`); `no-upstream-fix` must name the
 * fixed upstream version, the release that will bring it and a revisit date,
 * `no-fix` (no fixed version anywhere) why it is not exploitable here and a
 * revisit date, and `release-age-wait` the fixed version and the date it
 * clears our release-age wait. Each entry fails after its date, so it cannot
 * outlive the upgrade or go unexamined. Rules: docs/agents/docker-images.md.
 *
 * scripts/osv-gate.ts holds osv-scanner.toml to the same categories and date
 * rules (`exceptionFormatProblems`); keep the two in step.
 *
 * pensarai/console runs a copy of this file at the same path. Keep the two in
 * sync: a change to either copy's logic goes into the other.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse } from "yaml";

export const CATEGORIES = [
  "offensive-tool",
  "build-tool",
  "false-positive",
  "no-upstream-fix",
  "no-fix",
  "release-age-wait",
] as const;
const PATH_CATEGORIES = new Set(["offensive-tool", "build-tool"]);
const ENTRY_KEYS = new Set(["vulnerability", "reason", "package"]);
const PACKAGE_KEYS = new Set(["name", "version", "type", "location"]);
const REASON = new RegExp(`^(${CATEGORIES.join("|")}): \\S`);
const FIXED_IN = /\bfixed in \S+ (?:\d+:)?v?\d+(?:\.\d+)+/i;
const ARRIVES_WITH = /\barrives with \S/i;
const CLEARS_ON = /\bclears the wait on (\d{4}-\d{2}-\d{2})\b/i;
const REVISIT_BY = /\brevisit by (\d{4}-\d{2}-\d{2})\b/i;
const REVISIT_CATEGORIES = new Set(["no-upstream-fix", "no-fix"]);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const nonEmpty = (value: unknown): value is string =>
  typeof value === "string" && value.trim() !== "";

const isDate = (value: string) => {
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().startsWith(value);
};

/**
 * `today` is a UTC `YYYY-MM-DD`; a `release-age-wait` entry fails after the
 * date it clears the wait, and a `no-upstream-fix` or `no-fix` entry after its
 * revisit date.
 */
export function checkGrypeConfig(
  text: string,
  today = new Date().toISOString().slice(0, 10),
): string[] {
  const config: unknown = parse(text);
  if (!isRecord(config) || !Array.isArray(config.ignore))
    return ["the file must be a mapping with an `ignore` list"];
  const problems = Object.keys(config)
    .filter((key) => key !== "ignore")
    .map(
      (key) => `unexpected top-level key \`${key}\`; only \`ignore\` is read`,
    );

  config.ignore.forEach((entry: unknown, index: number) => {
    const at = `ignore[${index}]`;
    if (!isRecord(entry)) {
      problems.push(`${at} is not a mapping`);
      return;
    }
    for (const key of Object.keys(entry))
      if (!ENTRY_KEYS.has(key))
        problems.push(`${at} has unexpected key \`${key}\``);

    const { vulnerability, reason, package: pkg } = entry;
    if (vulnerability !== undefined && !nonEmpty(vulnerability))
      problems.push(`${at}.vulnerability must be a vulnerability id`);
    if (!isRecord(pkg) || !(nonEmpty(pkg.name) || nonEmpty(pkg.location))) {
      problems.push(
        `${at} needs a \`package\` with a \`name\` or \`location\``,
      );
    } else {
      for (const key of Object.keys(pkg))
        if (!PACKAGE_KEYS.has(key))
          problems.push(`${at}.package has unexpected key \`${key}\``);
    }

    if (!nonEmpty(reason) || !REASON.test(reason)) {
      problems.push(
        `${at}.reason must start with one of ${CATEGORIES.map((c) => `\`${c}:\``).join(", ")} and say why`,
      );
      return;
    }
    const category = reason.slice(0, reason.indexOf(":"));
    if (vulnerability === undefined && !PATH_CATEGORIES.has(category))
      problems.push(
        `${at} accepts every finding in a package, which only \`offensive-tool\` and \`build-tool\` may do; name the \`vulnerability\``,
      );
    if (
      category === "no-upstream-fix" &&
      !(FIXED_IN.test(reason) && ARRIVES_WITH.test(reason))
    )
      problems.push(
        `${at}.reason must name the fixed version ("fixed in <package> <version>") and the release that brings it ("arrives with <release>")`,
      );
    if (REVISIT_CATEGORIES.has(category)) {
      const revisit = REVISIT_BY.exec(reason)?.[1];
      if (!revisit || !isDate(revisit))
        problems.push(
          `${at}.reason must say when to check again for a fix ("revisit by YYYY-MM-DD")`,
        );
      else if (revisit < today)
        problems.push(
          `${at} was due for a revisit on ${revisit}; check for a fix, then upgrade and remove the entry or set a new revisit date`,
        );
    }
    if (category === "release-age-wait") {
      const clears = CLEARS_ON.exec(reason)?.[1];
      if (!FIXED_IN.test(reason) || !clears || !isDate(clears))
        problems.push(
          `${at}.reason must name the fixed version ("fixed in <package> <version>") and the date it clears the release-age wait ("clears the wait on YYYY-MM-DD")`,
        );
      else if (clears < today)
        problems.push(
          `${at} waited for a release that cleared the wait on ${clears}; land the upgrade and remove the entry`,
        );
    }
  });
  return problems;
}

function main() {
  const path = resolve(import.meta.dir, "..", ".grype.yaml");
  const problems = checkGrypeConfig(readFileSync(path, "utf8"));
  if (!problems.length) {
    console.log(
      "check-grype-config: OK — every accepted finding has a reason.",
    );
    return;
  }
  for (const problem of problems)
    console.log(`::error file=.grype.yaml::${problem}.`);
  console.error(
    `check-grype-config: ${problems.length} problems. See docs/agents/docker-images.md.`,
  );
  process.exit(1);
}

if (import.meta.main) main();
