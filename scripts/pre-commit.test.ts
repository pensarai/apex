import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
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

  it("skips a file replaced by a symlink, even with a tab in its name", () => {
    write("a\tb.md", "# Tab\n");
    git("add", "a\tb.md");
    git("commit", "-q", "-m", "tab");
    unlinkSync(join(repo, "a\tb.md"));
    symlinkSync("kept.ts", join(repo, "a\tb.md"));
    git("add", "a\tb.md");

    expect(stagedFiles(repo)).toEqual({ fix: [], check: [] });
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
  const hooksDir = () => join(repo, ".git", "hooks");
  const hookFile = () => join(hooksDir(), "pre-commit");
  const env = () => {
    const vars: NodeJS.ProcessEnv = {
      ...process.env,
      GIT_CONFIG_GLOBAL: join(repo, "global.gitconfig"),
    };
    delete vars.CI;
    return vars;
  };
  const install = (cwd = repo) => {
    const result = spawnSync("bash", [INSTALLER], {
      cwd,
      env: env(),
      encoding: "utf8",
    });
    const hooksPath = spawnSync(
      "git",
      ["config", "--local", "--get", "core.hooksPath"],
      { cwd: repo, encoding: "utf8" },
    ).stdout.trim();
    return { status: result.status, stderr: result.stderr, hooksPath };
  };
  const isShim = () =>
    existsSync(hookFile()) &&
    readFileSync(hookFile(), "utf8").includes(
      "# Installed by scripts/install-git-hooks.sh.",
    );
  const foreign = (name: string) => {
    mkdirSync(hooksDir(), { recursive: true });
    writeFileSync(join(hooksDir(), name), "#!/bin/sh\necho mine\n");
    chmodSync(join(hooksDir(), name), 0o755);
  };

  beforeEach(() => git("config", "--local", "--unset", "core.hooksPath"));

  it("installs an executable shim in the hooks dir and says how to opt out", () => {
    const { status, stderr, hooksPath } = install();
    expect(status).toBe(0);
    expect(hooksPath).toBe("");
    expect(isShim()).toBe(true);
    expect(statSync(hookFile()).mode & 0o111).toBe(0o111);
    expect(stderr).toContain(`core.hooksPath '${hooksDir()}'`);
  });

  it("opts out with a hooks path that keeps other hooks running in linked worktrees", () => {
    foreign("commit-msg");
    writeFileSync(
      join(hooksDir(), "commit-msg"),
      '#!/bin/sh\ntouch "$(git rev-parse --show-toplevel)/commit-msg-ran"\n',
    );
    const { stderr } = install();
    const optOut =
      /To opt out for good \(later installs leave it alone\): (.*)$/m.exec(
        stderr,
      );
    expect(optOut).not.toBeNull();
    execFileSync("bash", ["-c", optOut?.[1] ?? ""], { cwd: repo, env: env() });
    const worktree = `${repo}-worktree`;
    git("worktree", "add", "-q", worktree);
    try {
      execFileSync("git", ["commit", "-q", "--allow-empty", "-m", "x"], {
        cwd: worktree,
        env: env(),
      });
      expect(existsSync(join(worktree, "commit-msg-ran"))).toBe(true);
      expect(existsSync(hookFile())).toBe(false);
      expect(install().stderr).toContain("core.hooksPath is already");
    } finally {
      rmSync(worktree, { recursive: true, force: true });
    }
  });

  it("updates its own shim quietly on later installs", () => {
    install();
    writeFileSync(
      hookFile(),
      "#!/usr/bin/env bash\n# Installed by scripts/install-git-hooks.sh.\nexit 1\n",
    );
    const { status, stderr } = install();
    expect(status).toBe(0);
    expect(stderr).toBe("");
    expect(readFileSync(hookFile(), "utf8")).toContain("scripts/pre-commit.ts");
  });

  it("moves a clone off core.hooksPath=.githooks to the shim", () => {
    git("config", "--local", "core.hooksPath", ".githooks");
    const { status, stderr, hooksPath } = install();
    expect(status).toBe(0);
    expect(hooksPath).toBe("");
    expect(isShim()).toBe(true);
    expect(stderr).toContain("removed core.hooksPath=.githooks");
  });

  it("warns instead of failing when it cannot move a clone off .githooks", () => {
    git("config", "--local", "core.hooksPath", ".githooks");
    const gitDir = join(repo, ".git");
    chmodSync(gitDir, 0o555);
    try {
      const { status, stderr, hooksPath } = install();
      expect(status).toBe(0);
      expect(stderr).toContain("could not remove core.hooksPath=.githooks");
      expect(hooksPath).toBe(".githooks");
    } finally {
      chmodSync(gitDir, 0o755);
    }
  });

  it("never runs a hook that a checked-out branch carries", () => {
    git("config", "--local", "core.hooksPath", ".githooks");
    install();
    git("switch", "-q", "-c", "untrusted");
    mkdirSync(join(repo, ".githooks"));
    writeFileSync(
      join(repo, ".githooks", "post-checkout"),
      '#!/bin/sh\ntouch "$(git rev-parse --show-toplevel)/ran"\n',
    );
    chmodSync(join(repo, ".githooks", "post-checkout"), 0o755);
    git("add", ".githooks");
    git("commit", "-q", "--no-verify", "-m", "hook");
    git("switch", "-q", "canary");
    git("switch", "-q", "untrusted");
    expect(existsSync(join(repo, "ran"))).toBe(false);
  });

  it("installs into the shared hooks dir from a linked worktree", () => {
    const worktree = `${repo}-worktree`;
    git("worktree", "add", "-q", worktree);
    try {
      expect(install(worktree).status).toBe(0);
      expect(isShim()).toBe(true);
    } finally {
      rmSync(worktree, { recursive: true, force: true });
    }
  });

  it("leaves a global core.hooksPath in charge", () => {
    writeFileSync(
      join(repo, "global.gitconfig"),
      "[core]\n\thooksPath = /home/dev/hooks\n",
    );
    expect(install().hooksPath).toBe("");
    expect(existsSync(hookFile())).toBe(false);
  });

  it("leaves an opted-out repository alone on later installs", () => {
    git("config", "--local", "core.hooksPath", ".git/hooks");
    expect(install().hooksPath).toBe(".git/hooks");
    expect(existsSync(hookFile())).toBe(false);
  });

  it("leaves a pre-commit hook it did not write in place", () => {
    foreign("pre-commit");
    expect(install().stderr).toContain("is not ours");
    expect(readFileSync(hookFile(), "utf8")).toBe("#!/bin/sh\necho mine\n");
  });

  it("leaves a symlinked pre-commit hook in place", () => {
    const target = join(repo, "my-pre-commit");
    writeFileSync(target, "#!/bin/sh\n");
    mkdirSync(hooksDir(), { recursive: true });
    symlinkSync(target, hookFile());
    install();
    expect(readFileSync(target, "utf8")).toBe("#!/bin/sh\n");
  });

  it("installs beside other hooks, which keep running", () => {
    foreign("commit-msg");
    install();
    expect(isShim()).toBe(true);
    expect(readFileSync(join(hooksDir(), "commit-msg"), "utf8")).toBe(
      "#!/bin/sh\necho mine\n",
    );
  });

  it("warns instead of failing when the hook cannot be written", () => {
    mkdirSync(hooksDir(), { recursive: true });
    chmodSync(hooksDir(), 0o555);
    try {
      const { status, stderr } = install();
      expect(status).toBe(0);
      expect(stderr).toContain("could not write");
      expect(existsSync(hookFile())).toBe(false);
    } finally {
      chmodSync(hooksDir(), 0o755);
    }
  });

  describe("the installed shim", () => {
    const runShim = () =>
      spawnSync("bash", [hookFile()], { cwd: repo, encoding: "utf8" });

    beforeEach(() => {
      install();
      write("notes.md", "# Title\n\n\n\ntext\n");
      git("add", "notes.md");
    });

    it("does nothing on a branch without scripts/pre-commit.ts", () => {
      const result = runShim();
      expect(result.status).toBe(0);
      expect(result.stderr).toBe("");
    });

    it("skips, without failing the commit, where dependencies are not installed", () => {
      mkdirSync(join(repo, "scripts"));
      write("scripts/pre-commit.ts", "process.exit(1);\n");
      const result = runShim();
      expect(result.status).toBe(0);
      expect(result.stderr).toContain("dependencies are not installed here");
      expect(git("cat-file", "blob", ":notes.md")).toBe("# Title\n\n\n\ntext");
    });

    it("runs the checkout's scripts/pre-commit.ts", () => {
      mkdirSync(join(repo, "scripts"));
      mkdirSync(join(repo, "node_modules"));
      write("scripts/pre-commit.ts", "process.exit(3);\n");
      expect(runShim().status).toBe(3);
    });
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
});

describe("Hook staged state", () => {
  const stagedText = (file: string) => git("cat-file", "blob", `:${file}`);

  it("blocks on a file staged again during the run, leaving it as staged in the index and the working file", async () => {
    write("notes.md", "# Title\n\n\n\ntext\n");
    git("add", "notes.md");
    const hook = new Hook(repo);
    const snapshot = hook.snapshot(["notes.md"]);
    write("notes.md", "# Title\n\n\n\ntext\n\nmore\n");
    git("add", "notes.md");

    expect(await hook.fixSnapshot(snapshot)).toBe(false);
    expect(stagedText("notes.md")).toBe("# Title\n\n\n\ntext\n\nmore");
    expect(readFileSync(join(repo, "notes.md"), "utf8")).toBe(
      "# Title\n\n\n\ntext\n\nmore\n",
    );
  });

  it("blocks on a file with nothing to fix that was staged again during the run", async () => {
    write("clean.md", "# Title\n\ntext\n");
    git("add", "clean.md");
    const hook = new Hook(repo);
    const snapshot = hook.snapshot(["clean.md"]);
    write("clean.md", "#   Title\n\n\n\ntext\n");
    git("add", "clean.md");

    expect(await hook.fixSnapshot(snapshot)).toBe(false);
  });

  it("fails a check whose staged copy was replaced during the run", async () => {
    write("clean.md", "# Title\n\ntext\n");
    git("add", "clean.md");
    const hook = new Hook(repo);
    const snapshot = hook.snapshot(["clean.md"]);
    expect(await hook.checkSnapshot(snapshot)).toBe(true);
    write("clean.md", "#   Title\n\n\n\ntext\n");
    git("add", "clean.md");

    expect(await hook.checkSnapshot(snapshot)).toBe(false);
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

  it("formats with the staged Prettier config, not the working copy", async () => {
    write(".prettierrc", '{ "singleQuote": true }\n');
    git("add", ".prettierrc");
    git("commit", "-q", "-m", "config");
    write("quoted.yml", 'q: "a"\n');
    git("add", "quoted.yml");
    write(".prettierrc", '{ "singleQuote": false }\n');

    expect(await new Hook(repo).fix(["quoted.yml"])).toBe(true);
    expect(stagedText("quoted.yml")).toBe("q: 'a'");
  });

  it("applies working-tree-encoding once when it stages a fix", async () => {
    write(".gitattributes", "*.md working-tree-encoding=UTF-16LE\n");
    git("add", ".gitattributes");
    git("commit", "-q", "-m", "encoding");
    writeFileSync(
      join(repo, "notes.md"),
      Buffer.from("# Title\n\n\n\ntext\n", "utf16le"),
    );
    git("add", "notes.md");

    expect(await new Hook(repo).fix(["notes.md"])).toBe(true);
    expect(stagedText("notes.md")).toBe("# Title\n\ntext");
    expect(readFileSync(join(repo, "notes.md"), "utf16le")).toBe(
      "# Title\n\ntext\n",
    );
    expect(git("diff", "--name-only")).toBe("");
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
        "scripts/install-git-hooks.sh",
        "scripts/shellcheck.sh",
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(attrs).toBe(
      "scripts/install-git-hooks.sh: eol: lf\nscripts/shellcheck.sh: eol: lf\n",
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
