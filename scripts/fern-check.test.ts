import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parse } from "yaml";

const workflow = parse(
  readFileSync(
    new URL("../.github/workflows/check.yml", import.meta.url),
    "utf8",
  ),
);
const detector = workflow.jobs.run.steps.find(
  (step: { id?: string }) => step.id === "fern",
);

describe.skipIf(process.platform === "win32")("Fern change detection", () => {
  let repo: string;

  function git(...args: string[]): string {
    return execFileSync(
      "git",
      [
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
        ...args,
      ],
      { cwd: repo, encoding: "utf8" },
    ).trim();
  }

  function commit(path: string): string {
    const file = join(repo, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, path);
    git("add", path);
    git("commit", "--quiet", "-m", path);
    return git("rev-parse", "HEAD");
  }

  function detect(event: string, before: string): string {
    const output = join(repo, "github-output");
    writeFileSync(output, "");
    execFileSync("bash", ["-e", "-c", detector.run], {
      cwd: repo,
      env: {
        ...process.env,
        GITHUB_EVENT_NAME: event,
        GITHUB_OUTPUT: output,
        PUSH_BEFORE: before,
      },
    });
    return readFileSync(output, "utf8");
  }

  beforeEach(() => {
    repo = mkdtempSync(join(tmpdir(), "fern-check-"));
    git("init", "--quiet", "--initial-branch=main");
    commit("initial");
  });

  afterEach(() => rmSync(repo, { recursive: true, force: true }));

  it("evaluates the detector for both pushes and PRs", () => {
    expect(detector.if).toBeUndefined();
  });

  it("skips a push that changes no Fern inputs", () => {
    const before = git("rev-parse", "HEAD");
    commit("README.md");
    expect(detect("push", before)).toBe("unchanged=true\n");
  });

  it("checks Fern when the first commit in a push deletes its only Fern file", () => {
    const before = commit("fern/docs.yml");
    git("rm", "fern/docs.yml");
    git("commit", "--quiet", "-m", "delete Fern");
    commit("README.md");
    expect(detect("push", before)).toBe("");
  });

  it("checks Fern when its workflow changes", () => {
    const before = git("rev-parse", "HEAD");
    commit(".github/workflows/check.yml");
    expect(detect("push", before)).toBe("");
  });

  it("checks Fern if the push comparison base is unavailable", () => {
    commit("README.md");
    expect(detect("push", "0".repeat(40))).toBe("");
  });

  it("uses the checkout's first parent for PRs", () => {
    commit("README.md");
    expect(detect("pull_request", "0".repeat(40))).toBe("unchanged=true\n");
  });
});
