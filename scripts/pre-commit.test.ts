import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  Hook,
  isFormatted,
  isTemporaryIndex,
  missingTooling,
  readStagedBlob,
  stagedFiles,
} from "./pre-commit";

const REPO_ROOT = join(__dirname, "..");

const INSTALLER = join(__dirname, "install-git-hooks.sh");

let repo: string;
const git = (...args: string[]) =>
  execFileSync("git", args, { cwd: repo, encoding: "utf8" }).trim();
const write = (path: string, body: string) =>
  writeFileSync(join(repo, path), body);

beforeEach(() => {
  repo = mkdtempSync(join(tmpdir(), "pre-commit-"));
  git("init", "-q", "-b", "canary");
  git("config", "user.email", "test@acme.example");
  git("config", "user.name", "test");
  git("config", "commit.gpgsign", "false");
  git("config", "core.hooksPath", "/dev/null");
  write("kept.ts", "export const a = 1;\n");
  write("partial.ts", "export const b = 1;\n");
  write("removed.ts", "export {}\n");
  git("add", "-A");
  git("commit", "-q", "-m", "base");
});

afterEach(() => rmSync(repo, { recursive: true, force: true }));

describe("stagedFiles", () => {
  it("fixes fully staged files, only checks partly staged ones, and skips deletions and unstaged work", () => {
    write("added.ts", "export const c = 1;\n");
    write("partial.ts", "export const b = 2;\n");
    git("add", "added.ts", "partial.ts");
    write("partial.ts", "export const b = 3;\n");
    git("rm", "-q", "removed.ts");
    write("kept.ts", "export const a = 2;\n");
    write("untracked.ts", "export const d = 1;\n");

    expect(stagedFiles(repo)).toEqual({
      fix: ["added.ts"],
      check: ["partial.ts"],
    });
  });

  it("checks a staged file deleted from the working tree, and skips staged symlinks", () => {
    write("gone.ts", "export const e = 1;\n");
    symlinkSync("kept.ts", join(repo, "link.ts"));
    git("add", "gone.ts", "link.ts");
    unlinkSync(join(repo, "gone.ts"));

    expect(stagedFiles(repo)).toEqual({ fix: [], check: ["gone.ts"] });
  });

  it("only checks every staged file when the commit runs through a temporary index", () => {
    write("added.ts", "export const c = 1;\n");
    git("add", "added.ts");

    expect(stagedFiles(repo, true)).toEqual({ fix: [], check: ["added.ts"] });
  });

  it("reads a file whose name is a pattern as that file, not the ones it matches", async () => {
    write("Ab.md", "# A\n");
    write("[A]b.md", "# Bracket\n\n\n\ntext\n");
    git("add", "Ab.md", "[A]b.md");

    expect(stagedFiles(repo).fix).toEqual(["Ab.md", "[A]b.md"]);
    expect(await new Hook(repo).fix(["[A]b.md"])).toBe(true);
    expect(git("cat-file", "blob", ":[A]b.md")).toBe("# Bracket\n\ntext");
    expect(git("cat-file", "blob", ":Ab.md")).toBe("# A");
  });

  it("reads staged names under a pathspec mode set in the environment", async () => {
    write("[A]b.md", "# Bracket\n\n\n\ntext\n");
    git("add", "[A]b.md");
    const saved = process.env.GIT_ICASE_PATHSPECS;
    process.env.GIT_ICASE_PATHSPECS = "1";
    try {
      expect(stagedFiles(repo).fix).toEqual(["[A]b.md"]);
      expect(await new Hook(repo).fix(["[A]b.md"])).toBe(true);
    } finally {
      if (saved === undefined) delete process.env.GIT_ICASE_PATHSPECS;
      else process.env.GIT_ICASE_PATHSPECS = saved;
    }
    expect(git("cat-file", "blob", ":[A]b.md")).toBe("# Bracket\n\ntext");
  });

  it("fixes a symlink replaced by a regular file", () => {
    symlinkSync("kept.ts", join(repo, "link.ts"));
    git("add", "link.ts");
    git("commit", "-q", "-m", "link");
    unlinkSync(join(repo, "link.ts"));
    write("link.ts", "export const l = 1;\n");
    git("add", "link.ts");

    expect(stagedFiles(repo)).toEqual({ fix: ["link.ts"], check: [] });
  });

  it("returns nothing when nothing is staged", () => {
    write("kept.ts", "export const a = 2;\n");
    expect(stagedFiles(repo)).toEqual({ fix: [], check: [] });
  });
});

describe("isTemporaryIndex", () => {
  it("is true only for the index `git commit <paths>` uses", () => {
    expect(isTemporaryIndex("/repo/.git/next-index-1783104.lock")).toBe(true);
    expect(isTemporaryIndex(".git/index")).toBe(false);
    expect(isTemporaryIndex("/repo/.git/index.lock")).toBe(false);
    expect(isTemporaryIndex(undefined)).toBe(false);
  });
});

describe("install-git-hooks.sh", () => {
  const install = () => {
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      GIT_CONFIG_GLOBAL: join(repo, "global.gitconfig"),
    };
    delete env.CI;
    const result = spawnSync("bash", [INSTALLER], {
      cwd: repo,
      env,
      encoding: "utf8",
    });
    const hooksPath = spawnSync(
      "git",
      ["config", "--local", "--get", "core.hooksPath"],
      { cwd: repo, encoding: "utf8" },
    ).stdout.trim();
    return { status: result.status, stderr: result.stderr, hooksPath };
  };
  const hooksDir = () => {
    const hooks = join(repo, ".git", "hooks");
    mkdirSync(hooks, { recursive: true });
    return hooks;
  };

  beforeEach(() => git("config", "--local", "--unset", "core.hooksPath"));

  it("points the repository at .githooks and says how to opt out", () => {
    const { status, stderr, hooksPath } = install();
    expect(status).toBe(0);
    expect(hooksPath).toBe(".githooks");
    expect(stderr).toContain("core.hooksPath .git/hooks");
  });

  it("leaves a global core.hooksPath in charge", () => {
    writeFileSync(
      join(repo, "global.gitconfig"),
      "[core]\n\thooksPath = /home/dev/hooks\n",
    );
    expect(install().hooksPath).toBe("");
  });

  it("leaves an opted-out repository alone on later installs", () => {
    git("config", "--local", "core.hooksPath", ".git/hooks");
    expect(install().hooksPath).toBe(".git/hooks");
  });

  it("leaves active hooks in the default hooks directory in place", () => {
    writeFileSync(join(hooksDir(), "commit-msg"), "#!/bin/sh\n");
    chmodSync(join(hooksDir(), "commit-msg"), 0o755);
    expect(install().hooksPath).toBe("");
  });

  it("counts a symlinked hook as active", () => {
    const target = join(repo, "my-pre-commit");
    writeFileSync(target, "#!/bin/sh\n");
    chmodSync(target, 0o755);
    symlinkSync(target, join(hooksDir(), "pre-commit"));
    expect(install().hooksPath).toBe("");
  });

  it("warns instead of failing when the config cannot be written", () => {
    const gitDir = join(repo, ".git");
    chmodSync(gitDir, 0o555);
    try {
      const { status, stderr, hooksPath } = install();
      expect(status).toBe(0);
      expect(stderr).toContain("could not set core.hooksPath");
      expect(hooksPath).toBe("");
    } finally {
      chmodSync(gitDir, 0o755);
    }
  });
});

describe("Hook.fix", () => {
  const stagedText = (file: string) => git("cat-file", "blob", `:${file}`);

  it("writes the fixed staged copy to the index and to an unchanged working file", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");

    expect(await new Hook(repo).fix(["notes.md"])).toBe(true);
    expect(stagedText("notes.md")).toBe("# Title\n\ntext");
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe(
      "# Title\n\ntext\n",
    );
  });

  it("keeps a working copy with converted line endings in step with the fix", async () => {
    git("config", "core.autocrlf", "true");
    write("notes.md", "# Title\r\n\r\n\r\n\r\ntext\r\n");
    git("add", "notes.md");

    expect(await new Hook(repo).fix(["notes.md"])).toBe(true);
    expect(stagedText("notes.md")).toBe("# Title\n\ntext");
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe(
      "# Title\r\n\r\ntext\r\n",
    );
    expect(git("diff", "--name-only")).toBe("");
  });

  it("replaces the working file, leaving hard links to it unchanged", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    // 0o666 includes group and other write, which a typical umask masks.
    chmodSync(join(repo, "notes.md"), 0o666);
    linkSync(join(repo, "notes.md"), join(repo, "snapshot.md"));
    git("add", "notes.md");

    expect(await new Hook(repo).fix(["notes.md"])).toBe(true);
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe(
      "# Title\n\ntext\n",
    );
    expect(statSync(join(repo, "notes.md")).mode & 0o777).toBe(0o666);
    expect(readFileSync(join(repo, "snapshot.md"), "utf8")).toBe(
      "# Title\n\n\n\ntext\n",
    );
    expect(git("status", "--porcelain", "--", "notes.md")).toBe("A  notes.md");
  });

  it("leaves an edited assume-unchanged working file alone", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");
    git("update-index", "--assume-unchanged", "notes.md");
    write("notes.md", "local edit\n");

    expect(await new Hook(repo).fix(["notes.md"])).toBe(true);
    expect(stagedText("notes.md")).toBe("# Title\n\ntext");
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe("local edit\n");
  });

  it("leaves a working file edited during the run alone and stages only the fixed copy", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");
    write("notes.md", "edited meanwhile\n");

    expect(await new Hook(repo).fix(["notes.md"])).toBe(true);
    expect(stagedText("notes.md")).toBe("# Title\n\ntext");
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe(
      "edited meanwhile\n",
    );
  });

  it("leaves a file staged again during the run as staged, in the index and the working file", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");
    const hook = new Hook(repo);
    const snapshot = hook.snapshot(["notes.md"]);
    write("notes.md", "# Title\n\n\n\ntext\n\nmore\n");
    git("add", "notes.md");

    expect(await hook.fixSnapshot(snapshot)).toBe(true);
    expect(stagedText("notes.md")).toBe("# Title\n\n\n\ntext\n\nmore");
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe(
      "# Title\n\n\n\ntext\n\nmore\n",
    );
  });

  it("judges Prettier ignores by the staged .prettierignore, not the working copy", async () => {
    write(".prettierignore", "");
    git("add", ".prettierignore");
    git("commit", "-q", "-m", "ignore");
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");
    write(".prettierignore", "notes.md\n");

    expect(await new Hook(repo).check(["notes.md"])).toBe(false);

    git("add", ".prettierignore");
    expect(await new Hook(repo).check(["notes.md"])).toBe(true);
  });
});

describe("missingTooling", () => {
  it("finds Biome and Prettier installed in this checkout", () => {
    expect(missingTooling()).toBeNull();
  });

  it("counts a tool resolved from outside the checkout's node_modules as missing", () => {
    expect(missingTooling(join(repo, "node_modules"))).toBe("prettier");
  });
});

describe(".gitattributes", () => {
  it("checks the shell scripts out with LF endings, which bash needs", () => {
    const attrs = execFileSync(
      "git",
      [
        "check-attr",
        "eol",
        "--",
        ".githooks/pre-commit",
        "scripts/install-git-hooks.sh",
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(attrs).toBe(
      ".githooks/pre-commit: eol: lf\nscripts/install-git-hooks.sh: eol: lf\n",
    );
  });
});

describe("isFormatted", () => {
  it("skips what Prettier does not format here: Biome's files, and ignored ones", async () => {
    expect(
      await isFormatted(
        "scripts/install-git-hooks.sh",
        "echo   hi\n",
        REPO_ROOT,
      ),
    ).toBe(true);
    expect(await isFormatted("src/x.ts", "const   a=1", REPO_ROOT)).toBe(true);
    expect(
      await isFormatted(
        "src/core/skills/x/SKILL.md",
        "#   T\n\n\n\nx",
        REPO_ROOT,
      ),
    ).toBe(true);
  });

  it("flags unformatted Markdown and YAML and passes formatted, with the repo config", async () => {
    expect(await isFormatted("notes.md", "#   T\n\n\n\nx\n", REPO_ROOT)).toBe(
      false,
    );
    expect(await isFormatted("notes.md", "# T\n\nx\n", REPO_ROOT)).toBe(true);
    expect(await isFormatted("x.yml", "a:   1\n", REPO_ROOT)).toBe(false);
    expect(await isFormatted("x.yml", "a: 1\n", REPO_ROOT)).toBe(true);
  });
});

describe("isFormatted with .editorconfig", () => {
  it("applies .editorconfig the way the Prettier CLI does", async () => {
    write(".editorconfig", "root = true\n\n[*.yml]\nindent_size = 4\n");
    expect(await isFormatted("data.yml", "a:\n    b: 1\n", repo)).toBe(true);
    expect(await isFormatted("data.yml", "a:\n  b: 1\n", repo)).toBe(false);
  });
});

describe("Hook with Biome", () => {
  const stagedText = (file: string) => git("cat-file", "blob", `:${file}`);

  beforeEach(() => {
    write(
      "biome.json",
      JSON.stringify({
        vcs: { enabled: true, clientKind: "git", useIgnoreFile: true },
        files: { includes: ["**", "!vendor"] },
        formatter: { indentStyle: "space" },
        linter: { rules: { suspicious: { noExplicitAny: "error" } } },
      }),
    );
    write(".gitignore", "generated/\n");
    git("add", "biome.json", ".gitignore");
    git("commit", "-q", "-m", "biome");
  });

  it("writes Biome's fix of the staged copy to the index and the working file", async () => {
    write("fixme.ts", "export const   a=1\n");
    git("add", "fixme.ts");

    expect(await new Hook(repo).fix(["fixme.ts"])).toBe(true);
    expect(stagedText("fixme.ts")).toBe("export const a = 1;");
    expect(readFileSync(join(repo, "fixme.ts"), "utf8")).toBe(
      "export const a = 1;\n",
    );
  });

  it("blocks on an error no fixer resolves, and still stages the fixes it made", async () => {
    write("bad.ts", "export const   a: any=1\n");
    git("add", "bad.ts");

    expect(await new Hook(repo).fix(["bad.ts"])).toBe(false);
    expect(stagedText("bad.ts")).toBe("export const a: any = 1;");
  });

  it("leaves files the Biome config or a .gitignore excludes alone", async () => {
    mkdirSync(join(repo, "vendor"));
    write("vendor/lib.ts", "export const   a=1\n");
    mkdirSync(join(repo, "generated"));
    write("generated/out.ts", "export const   a=1\n");
    git("add", "vendor/lib.ts");
    git("add", "-f", "generated/out.ts");

    const hook = new Hook(repo);
    expect(await hook.fix(["vendor/lib.ts", "generated/out.ts"])).toBe(true);
    expect(stagedText("vendor/lib.ts")).toBe("export const   a=1");
    expect(stagedText("generated/out.ts")).toBe("export const   a=1");
  });

  it("uses the staged Biome config, not the working copy", async () => {
    write("biome.json", JSON.stringify({ formatter: { enabled: false } }));
    write("fixme.ts", "export const   a=1\n");
    git("add", "fixme.ts");

    expect(await new Hook(repo).fix(["fixme.ts"])).toBe(true);
    expect(stagedText("fixme.ts")).toBe("export const a = 1;");
  });

  it("checks without changing the index or the working file", async () => {
    write("partial.ts", "export const   b=2\n");
    git("add", "partial.ts");
    write("partial.ts", "export const b = 3;\n");

    expect(await new Hook(repo).check(["partial.ts"])).toBe(false);
    expect(stagedText("partial.ts")).toBe("export const   b=2");
    expect(readFileSync(join(repo, "partial.ts"), "utf8")).toBe(
      "export const b = 3;\n",
    );
  });

  it("passes a check of formatted, clean staged copies", async () => {
    write("clean.ts", "export const c = 1;\n");
    write("notes.md", "# Title\n\ntext\n");
    git("add", "clean.ts", "notes.md");

    expect(await new Hook(repo).check(["clean.ts", "notes.md"])).toBe(true);
  });

  it("flags an unformatted staged Markdown file in a check", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");

    expect(await new Hook(repo).check(["notes.md"])).toBe(false);
  });
});

describe("readStagedBlob", () => {
  it("reads staged files larger than the default 1 MiB capture limit", () => {
    const big = `export const data = "${"x".repeat(2 * 1024 * 1024)}";\n`;
    write("big.ts", big);
    git("add", "big.ts");
    write("big.ts", "export {};\n");

    expect(readStagedBlob("big.ts", repo).toString("utf8")).toBe(big);
  });
});
