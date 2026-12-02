# AGENTS.md

## Repo contract

| Key        | Value                                                                                                                                                                                                                                     |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trunk      | `canary`, the default branch. PRs branch from and target it; each push to it publishes a prerelease. Releases publish from `release`.                                                                                                     |
| Bootstrap  | `bun install`, with Bun on `PATH` (see [Environment](#environment))                                                                                                                                                                       |
| Validation | `bun run test`, `bun run tsc`, `bun run lint`, `bun run format:check`, from the repo root. Add `bun run test:tui` for `src/tui/` changes, `bun run knip` for dependency or export changes, `bun run build` for CLI or build-path changes. |
| Format     | `bun run format` (Biome on JS/TS/JSON/CSS, Prettier on Markdown/YAML)                                                                                                                                                                     |
| Issues     | GitHub issues in `pensarai/apex` (see [CONTRIBUTING.md](./CONTRIBUTING.md)). PRs link one with `Fixes #N` only when they complete it.                                                                                                     |

## Topic rules

Rules that apply only to one area live in a topic file under [`docs/agents/`](docs/agents/), not in this file and not in nested `AGENTS.md` files. Before you change an area below, open its topic file and follow it; no agent loads these files on its own. This file still applies everywhere.

| Topic       | Paths and situations                                          | Topic file                                 |
| ----------- | ------------------------------------------------------------- | ------------------------------------------ |
| Terminal UI | `src/tui/`: dialogs, views, layout, colors, streaming display | [`docs/agents/tui.md`](docs/agents/tui.md) |

## Working in this repo

### Overview

Pensar Apex is an AI-powered penetration testing CLI tool with a terminal UI (TUI). Single-package TypeScript project using Bun as the runtime and package manager.

For the rationale behind every major product and architecture decision (why TUI, why `/pentest` vs `/operator`, why the swarm/sub-agent architecture, etc.), see **[decisions/](./decisions/index.md)**. When proposing new features or making architectural decisions, consult these records to ensure changes align with the product direction.

### Working principles

Bias to caution over speed on non-trivial work. Use judgment on trivial tasks.

**Think before coding.** State assumptions. If uncertain, ask. Present alternatives when ambiguous. Stop when confused — name what's unclear.

**Simplicity first.** Minimum code that solves the problem. No speculative abstractions. Would a senior engineer call this overcomplicated? Then simplify.

**Rule of three.** First time, just write it. Second time, hold your nose and repeat. Third time, extract. Two similar things aren't enough signal to know what the right abstraction is.

**Surgical changes.** Touch only what you must. Don't "improve" adjacent code, comments, or formatting. Don't refactor what isn't broken. Match existing style.

**Separate refactoring from feature work.** A change is either "make existing code better" or "add new behavior" — not both. If you need to refactor to land a feature cleanly, ship the refactor first.

**Don't accumulate tech debt.** Solve today's problem in a way that won't trap tomorrow's solver. Pick the abstraction that fits and avoid shortcuts that compound silently.

**Short-term fixes are okay if surfaced.** Sometimes a focused patch is the right call, not a migration — that's valid. But name what shortcut was taken and what the long-term path looks like, and ask whether to open a GitHub issue to track it.

**Goal-driven execution.** Define success, loop until verified. Don't blindly follow steps.

**Use the model only for judgment calls.** Classification, drafting, summarization, extraction. Not routing, retries, deterministic transforms. If code can answer, code answers.

**Surface conflicts, don't average them.** Two contradicting patterns? Pick one (more recent / more tested). Explain why. Flag the other for cleanup. Don't blend.

**Read before you write.** Read exports, immediate callers, shared utilities before adding code. "Looks orthogonal" is dangerous.

**Tests verify intent, not just behavior.** A test that can't fail when the business rule changes is wrong.

**Checkpoint after every significant step.** Summarize what's done, what's verified, what's left. If you lose track, stop and restate.

**Match the codebase's conventions, even if you disagree.** Conformance > taste. If a convention seems harmful, surface it — don't fork silently.

**Avoid verbose comments.** Code should speak for itself — well-named identifiers and small functions beat prose. If context is genuinely non-obvious (a hidden constraint, a workaround, surprising behavior), a brief one-liner is fine. Don't narrate what the code does or write multi-paragraph docstrings. The full standard is `.agents/skills/code-comments/SKILL.md`.

**Fail loud.** "Completed" is wrong if anything was silently skipped. Default to surfacing uncertainty.

### Closing the loop

At the end of a non-trivial session, reflect on what surfaced — surprises, recurring corrections, near-misses, missing guardrails, shortcuts you flagged. If anything stands out, propose a concrete way to prevent or address it next time:

- An entry in this `AGENTS.md` (a new gotcha, working principle, or convention).
- A new skill or slash command that codifies the workflow.
- A CI/CD check (lint rule, custom script, test) that catches the class of mistake automatically.
- A GitHub issue for follow-ups that won't land now — long-term refactors, the un-taken path behind a short-term fix, guardrails to consider.

Prefer the cheapest mechanism that actually closes the gap — a CI gate beats a written rule, a written rule beats hoping you remember. If a fix can land in this PR, propose it; otherwise, ask whether to open an issue so the follow-up stays visible. Don't ship the change without confirmation.

The bar is: future agents shouldn't hit the same wall. Trust compounds when guardrails do.

### Key commands

| Task                             | Command                |
| -------------------------------- | ---------------------- |
| Install deps                     | `bun install`          |
| Dev (watch mode)                 | `bun run dev`          |
| Start TUI directly               | `bun run start`        |
| Lint                             | `bun run lint`         |
| Lint (auto-fix)                  | `bun run lint:fix`     |
| Format check                     | `bun run format:check` |
| Format (write)                   | `bun run format`       |
| Lint + format + organize imports | `bun run check`        |
| Type check                       | `bun run tsc`          |
| Unit tests                       | `bun run test`         |
| Build                            | `bun run build`        |

See `package.json` `scripts` for the full list.

### Testing notes

- Unit tests (`src/core/installation/`, `src/core/findings/`, `src/core/credentials/`) and AI stream tests (`src/core/ai/ai.test.ts`) run without API keys.
- Integration tests (the `describe.skip` suites in `src/tests/`, and `src/core/api/attackSurface.test.ts`) require an `ANTHROPIC_API_KEY` (or other AI provider key) and make real network calls to external services (the default test timeout is two minutes; some tests set longer). They are currently skipped via `describe.skip` because they depend on a live staging server and LLM API calls.
- Some auth tests also require `TEST_AUTH_USERNAME` and `TEST_AUTH_PASSWORD` environment variables.
- Tests use vitest with the `node` environment and a 120-second default timeout (see `vitest.config.ts`).
- When making code changes, always run `bun run test` — all tests should pass (or be skipped) before committing.

### Key directories

- `src/core/agents/` — Agent implementations (auth, attack surface, pentest, offensive security)
- `src/core/ai/` — AI SDK wrappers and streaming utilities
- `src/core/api/` — Public API surface for running agents
- `src/core/auth/` — Centralized Pensar Console authentication (device flow, tokens, HMAC signing, workspaces)
- `src/core/credentials/` — Credential management
- `src/core/findings/` — Vulnerability findings registry
- `src/core/session/` — Session management
- `src/cli/` — Headless CLI commands
- `src/tests/` — Integration tests (many require live services)
- `src/tui/` — Terminal UI components

### CI

The CI pipeline (`.github/workflows/ci.yml`) runs these jobs in parallel on every PR and push to `main`/`canary`:

- **lint** — `bun run lint`, `bun run format:check` (Biome for JS/TS/JSON/CSS, Prettier for Markdown/YAML) and `bun run check:dependency-pins`
- **dead-code** — `bun run knip`
- **typecheck** — `tsc --noEmit`
- **test** — `bun run test` (vitest) and `bun run test:tui`
- **build** — full build + smoke test
- **Windows tool contracts** — the Windows-specific tool tests on `windows-latest`
- **vulnerable-dependencies** — the osv gate (PRs only; see below)
- **zizmor** — static analysis of the workflows themselves

### GitHub Actions — pinned to a commit SHA

A tag such as `@v4` can be repointed by whoever controls the action's repository, and the next run then executes their code with this repository's release credentials. So nothing a workflow runs is referenced by a movable name. The `zizmor` job in `.github/workflows/ci.yml` enforces this on every PR (config: `.github/zizmor.yml`).

- **Actions are pinned to a full commit SHA with the full version in a comment**: `uses: owner/repo@<40-character SHA> # v4.2.2`. This includes GitHub's own `actions/*`. The comment must be the release the SHA belongs to (`# v4` is rejected); upgrade tooling and the advisory check read the version from it.
- **Container images** (`container:`, `services.*.image`, `docker://`) carry a digest: `name:tag@sha256:<digest>`.
- **Bun is installed at one exact version**: every `oven-sh/setup-bun` step sets `bun-version` to the same exact release (`bun-version: 1.4.5`), never `latest` or a range. Change all of them together, to a release at least 7 days old.
- **Find the SHA from the release tag**: `gh api repos/<owner>/<repo>/git/ref/tags/<tag> --jq .object`. When `.type` is `tag`, follow it with `gh api repos/<owner>/<repo>/git/tags/<sha> --jq .object.sha`. Pin a release that has been out for at least 7 days.
- **Reach for `gh` or a few lines of shell before adding a third-party action.** Every action is code that runs with the job's token.
- **Check locally** with `zizmor --pedantic .` (`brew install zizmor`). Set `GH_TOKEN` to include the checks that need the GitHub API.
- **Permissions start empty.** Every workflow sets `permissions: {}`, and each job lists only what it uses. Each write, `id-token` or non-`contents` grant carries a comment saying what needs it: `contents: write # creates the release and its tag`.
- **Expressions never go inside a script.** Pass `${{ … }}` values to `run:` steps through `env:` and quote them (`"$VERSION"`). Default variables like `$GITHUB_EVENT_NAME` and `$GITHUB_SHA` are already in the environment.
- **Checkouts set `persist-credentials: false`** unless a later step runs git against the remote. Prefer `gh api` or `gh release` for tags and releases, which need no saved credential.
- **In-repo actions and workflows use the self-repository form**, `uses: $/.github/workflows/build.yml`, not `./`. An action that runs files from the checkout stays `./`, with an inline ignore saying why.
- **CI workflows set a `concurrency` group** that cancels superseded PR runs. A workflow where every event must run (a release, a publish, an event handler) uses a shared group with `queue: max`, so runs go one at a time and none is dropped. Without `queue: max` a group keeps only one pending run and cancels the older one, so `cancel-in-progress: false` alone is not a queue.
- **Never disable an audit or add an ignore to get a check green.** Each ignore in `.github/zizmor.yml` or inline `# zizmor: ignore[...]` comment says why the finding is safe. A new one needs the same, and a review. Otherwise fix the finding, or ask.

### Dependencies — exact versions

`bun.lock` pins what CI installs. `package.json` pins what we ask for: every version is exact, so a version only changes when a diff says so. A range such as `^1.2.3` lets `bun add <pkg>`, `bun update` or a regenerated lockfile pull a release nobody chose, and a compromised release arrives the same way. `bun run check:dependency-pins` enforces this in the CI lint job.

- **Versions are exact**: `"left-pad": "1.3.0"`, never `^`, `~`, `*`, `latest` or a tag. This covers `dependencies`, `devDependencies`, `optionalDependencies` and `overrides`. `bun add <pkg>` writes an exact version because `bunfig.toml` sets `exact = true`; do not remove that setting.
- **The one exception is a package in this repository's own workspace**, which is referenced with `workspace:*`. The check rejects an exact version there, because `*` and version numbers also match a same-named package on the public registry. There are no workspace packages today.
- **`peerDependencies` stay ranges.** They describe what a consumer may bring, not what we install.
- **This package is published.** Everyone who installs it gets its `dependencies` at exactly these versions, so keep them few, and ship a release when one of them needs a security fix.
- **Upgrades come from Renovate** (see [Upgrades — Renovate](#upgrades--renovate)). Change a version by hand only when adding a package, for a pin Renovate cannot update, or in an upgrade-only PR that a feature needs before Renovate opens one.
- **To change a version**, edit it (or `bun add <pkg>@<version>`), run `bun install`, and read the `bun.lock` diff: it should show that package and what it pulled in, nothing else.
- **Do not work around the release-age gate.** `bunfig.toml` refuses packages published less than 7 days ago (`minimumReleaseAge`). If an install fails on it, pick an older version; do not lower the setting or add to `minimumReleaseAgeExcludes` without asking.
- **Before adding a dependency**, check that a few lines of our own code would not do, that the package is maintained and widely used, and whether it runs an install script. Bun runs install scripts only for trusted packages. With no `trustedDependencies` in `package.json`, as here today, those are the packages on Bun's built-in default list (`bun pm default-trusted`). Defining `trustedDependencies` replaces that list, so the first time one is added, also list every default-trusted package we still need. A trusted package runs code on every machine that installs, so say why in the PR.
- **Run tools from the lockfile**: after `bun install`, `bunx <tool>` runs the installed, pinned version of a package we depend on. If the package is not installed, `bunx` downloads whatever version is current, so install first or name the version (`bunx <tool>@<version>`). Do not `bunx` or `npx` a package that is not in `bun.lock`.

### Upgrades — Renovate

The Renovate bot opens a PR against `canary` for every pin it can update: npm packages in `package.json`, `bun.lock` and `scripts/offsec-sandbox/package-lock.json`, action SHAs, image digests and tags, `bun-version` and `node-version` in workflows, the Fern CLI version in `fern/fern.config.json`, and every version under a `# renovate:` comment. Every merged upgrade ships to users in the next release. Its config is in two places, each with the reason for every rule beside it:

- **The shared preset, [`pensarai/renovate-config`](https://github.com/pensarai/renovate-config) (`default.json5`), is the policy for every Pensar repo**: the release-age wait, no auto-merge, exact pins and digests, security fixes, lockfile maintenance, the dependency dashboard, the shared groups, and the managers for `# renovate:` comments. Change policy there, in a PR to that repo: a change there changes upgrades in every repo as soon as it merges.
- **[`.github/renovate.json5`](.github/renovate.json5) is apex's own**: it extends the preset as `github>pensarai/renovate-config:default.json5` and adds only what is specific to this repo. A rule another repo would need goes in the preset, not here.

An upgrade is a reviewed change of its own, so a stale pin is fixed through the bot, not alongside unrelated work.

- **Do not hand-bump a version inside a feature PR.** If a feature needs a newer release, land the upgrade first in its own PR (Renovate's, or a hand-written one held to the same release-age wait), then build on it.
- **The release-age wait**: no branch or PR exists until a release is 7 days old, 14 for a major. Security fixes (`vulnerabilityAlerts`) skip the wait and open at once; bun's own 7-day `minimumReleaseAge` still applies to `bun.lock`, so such a PR can fail to install until the release is old enough. `@pensar/apex` in the Kali image (`container/Dockerfile`) skips Renovate's wait because it is our own release. Do not shorten or bypass either wait (`minimumReleaseAge`, `internalChecksFilter`, a package rule, or ticking a pending update on the dependency dashboard issue).
- **Nothing auto-merges.** A human reviews and merges every bot PR, security fixes included. Do not set `automerge`, merge a bot PR yourself, or push to the bot's branch.
- **Grouped PRs** move related packages together (bun, Node, AI SDK and model clients, and the other groups in the preset). A grouped PR is reviewed and merged whole; to hold one package back, say so on the PR or the dashboard.
- **Reviewing a bot PR**: read the release notes it links for breaking changes, and the lockfile diff (only the named packages and what they pull in). Check that CI, including `vulnerable-dependencies`, is green.

**Every pin needs a manager.** The built-in managers read `package.json`, the lockfiles, workflows and Dockerfile `FROM` / `COPY --from` images. Any other pinned version or download gets a `# renovate:` comment directly above it, in a shape a custom manager in the preset or `.github/renovate.json5` matches, or Renovate never sees it:

- `ADD --checksum` of a GitHub release file in a Dockerfile: `# renovate: datasource=github-release-attachments depName=<owner>/<repo>` above each `ADD`, then `ADD --checksum=sha256:<hash> \` with the URL on the next line (a one-line `ADD` is not matched), and the exact release tag in the URL. Not `github-releases`, whose digest is a commit, not the file's SHA-256.
- `ARG` / `ENV` `*_VERSION` in a Dockerfile: `# renovate: datasource=<datasource> depName=<name>`, with `extractVersion` if the tag has a `v`.
- A global install in a Dockerfile: `# renovate: datasource=npm depName=<package>` above `RUN bun install -g <package>@<version>`.
- A tool in a workflow: the comment, then `<TOOL>_VERSION:` and, for a download, `<TOOL>_SHA256:` on the next line, so the version and hash move together. With `github-release-attachments` the version is the exact release tag, `v` included. An action that installs its tool (zizmor-action) keeps `version: latest` with no comment: it installs only versions it bundles a lock for, so its SHA pin, which Renovate updates, sets the version.

**Keep `# renovate:` comments correct.** When you change a commented line, keep the comment directly above it with nothing in between, and keep its `depName` and datasource naming what the line installs. A comment that no longer matches is skipped without an error, and the pin silently stops moving.

**A pin no manager can read is bumped by hand.** Prefer a `# renovate:` comment or a new custom manager (in the preset if the shape could occur in any repo, in `.github/renovate.json5` if only apex has it). If neither works, list the pin in this section with where it lives and why, and bump it by changing the version or URL and its hash in one commit: take the hash from the release's published checksums and confirm it by hashing the file yourself.

After changing `.github/renovate.json5`, run `renovate-config-validator --strict --no-global .github/renovate.json5` from the `renovate/renovate` image at a pinned version (without `--no-global` it checks the file as self-hosted global config), and check that a lookup dry run (`RENOVATE_PLATFORM=local`, `RENOVATE_DRY_RUN=lookup`) finds the pin. The dry run reads the preset from its `main`; to try a preset branch, add `#<branch>` to the `extends` entry in a scratch copy, never in a commit.

### Docker images — pinned bases and checked downloads

A tag such as `node:22-slim` or `latest` can be repointed, and an install script fetched at build time runs whatever its host serves that day. So every image builds from inputs a diff has to change. `bun run check:dockerfile-pins` enforces this for every tracked `Dockerfile`, `Dockerfile.*` and `*.Dockerfile` in the CI lint job. Its rules are structural, so it never has to work out what a shell command does. They match text anywhere in an instruction, quoted or not, so a URL or `npm install` in an `echo` fails too; keep such text out of Dockerfiles.

- **Images are literal and digest-pinned**: `FROM node:22.23.5-slim@sha256:<digest>`. Keep the tag for readers; the digest is what is pulled. The same holds for an image named in `COPY --from=` or `RUN --mount=…,from=`. A build stage defined earlier in the file and `scratch` need no digest. No `$` in an image reference.
- **Downloads use `ADD --checksum` in a download stage, and nothing else**: a URL may appear only in an `ADD` with a literal `--checksum=sha256:<hash>`, inside a `FROM scratch AS <name>` stage that holds only such `ADD`s. A URL anywhere else (`RUN`, including `curl`, `wget` and `git clone`, or `ENV`, `ARG`, `COPY`) fails. For a per-architecture file, `ADD` each architecture's file with its own hash. Take each hash from the release's published checksums and confirm it by hashing the file yourself.
- **A download stage is used only through `RUN --mount=type=bind,from=<name>,target=<dir>`**, never `COPY --from` or `FROM`. The legacy (non-BuildKit) builder ignores `--checksum` but cannot run `RUN --mount`, so the build fails there instead of installing an unchecked file. BuildKit is the default in Docker Engine 23+, `docker compose` and Daytona; `ADD --checksum` needs Engine 25+.
- **No heredocs**: any `<<` in a `RUN`, `COPY`, `ADD` or `ONBUILD` instruction fails, quoted or not, so the check never has to work out where a heredoc ends. Put a multi-line script in a committed file and `COPY` it in, or bind-mount it with `RUN --mount=type=bind,source=<path>,target=<path>`.
- **No `curl | bash`**: copy a tool from its digest-pinned official image (`COPY --from=oven/bun:<version>@sha256:…`), or download its release as above.
- **npm packages come from a committed lockfile**: install with `npm ci` from a `package-lock.json` in this repository, never `npm install <pkg>`. Add that lockfile to `GATED_LOCKFILES` in `scripts/osv-gate.ts` so the vulnerable-dependency gate scans it; the check fails on a committed `package-lock.json` that is not listed there. Run `npx` and `bunx` as `npx --no-install` / `bunx --no-install`, so they only run what the lockfile installed. A global `bun install -g` names a literal exact version (`@pensar/apex@2.7.0`), under a `# renovate:` comment (see [Upgrades — Renovate](#upgrades--renovate)).
- **System packages** (`apt-get`, `apk`) are not pinned by version; the pinned base image fixes the distribution release they come from.

### Vulnerable dependencies — the osv gate

The `vulnerable-dependencies` CI job runs `scripts/osv-gate.ts` on every PR. It scans each gated lockfile (`GATED_LOCKFILES`: `bun.lock` and `scripts/offsec-sandbox/package-lock.json`, which the offsec sandbox images install with `npm ci`) and the merge base's copy in one offline `osv-scanner` run, so all of them match the same advisory database under the same exceptions, and fails when the PR introduces a critical or high advisory (CVSS 7.0 and up) or any malware advisory, dev dependencies included. GitHub's dependency graph reads only `package.json`, so a clean Dependabot page does not mean a clean lockfile; this gate reads every locked package. Run it locally with `bun run check:osv-gate` (needs `osv-scanner` on your `PATH`).

- **Introduced means new to that package.** An advisory already on that package version at the base does not block, and neither does an affected version that replaces one the PR removed, so upgrading to a less vulnerable version passes. Adding a second affected version beside one already there blocks. Advisories already in the lockfile and the licenses of added packages appear in the job summary only. An introduced advisory with no score is a warning, unless it is malware, which always blocks.
- **The gate checks that `osv-scanner` read every package.** It reads each lockfile itself and fails when a registry package in the PR's copy is missing from the scanner's result, because a package the scanner never read is never checked for advisories. It counts each name and version once, and does not count workspace, link, file or Git entries, or Bun tarballs. A package that osv-scanner reports a `[[PackageOverrides]]` entry with `ignore = true` left out is excepted, so the scanner's own matching decides (a `group` filter matches nothing in a `bun.lock`, which has no dependency groups). A shortfall in the merge base's copy is a warning in the job summary only. A lockfile entry the gate cannot read also fails it: regenerate the lockfile with the package manager instead of editing it by hand.
- **A new lockfile is gated by adding it to `GATED_LOCKFILES`** in `scripts/osv-gate.ts`. A lockfile the PR adds has no base, so every advisory in it counts as introduced.
- **Fix the dependency first**: upgrade, choose another package, or pin a patched transitive in `overrides`. A blocking advisory with no fixed version still blocks.
- **An exception is an `[[IgnoredVulns]]` entry in `osv-scanner.toml`** with the advisory `id` and a `reason` that says why it is safe here (not reachable, dev-only path, no fix and accepted). The gate fails on an entry without a reason, and on a `[[PackageOverrides]]` entry that ignores a package or its vulnerabilities without one. `ignoreUntil` is optional. Write the file as those two tables with one-line `key = value` entries: the gate rejects top-level keys, inline tables, other tables, multi-line values and a key set twice in one entry rather than guess what `osv-scanner` makes of them. Never add one just to get the check green; it is reviewed like any other change.

### TUI startup flow

On first launch, the TUI shows a "Responsible Use Disclosure" screen that must be accepted (press Enter). After acceptance, if no AI provider API key is configured, it routes to the Provider Manager screen. Config is stored in `~/.pensar/`.

### Environment

- Bun must be on `PATH`. After installing via `curl -fsSL https://bun.sh/install | bash`, add `$HOME/.bun/bin` to PATH.
- No database or Docker required for development or running the TUI.
- AI provider API key (e.g. `ANTHROPIC_API_KEY`) is needed for pentesting features and integration tests, but not for basic TUI operation or unit tests.

### Code hygiene

**Clean up dead code.** When removing a feature or command, delete all associated code paths — route entries, component files, registry entries. Don't leave orphaned code "in case we need it later."

**Use typed enumerations.** Finite sets (command categories, provider types, agent phases) must use TypeScript union types or enums, not free-form strings. This catches invalid values at compile time and keeps ordering/grouping explicit.

### Barrel files

**Module barrels, not folder barrels.** A directory has an `index.ts` if and only if it is a _module_ — a cohesive unit with a deliberate public API. Internal files of a module are private; cross-module imports must go through the barrel.

Two-question test before adding (or keeping) an `index.ts`:

1. Does the directory have a public API distinct from its internals?
2. Is there a stable, intentional set of exports the module commits to?

If both answers are "yes", keep the barrel. If either is "no", don't — import individual files directly.

Anti-patterns:

- **Folder barrels** — `index.ts` re-exporting unrelated siblings just because they share a directory. Adds noise, hides nothing.
- **Half-bypassed barrels** — barrel exists; some callers use it, others reach past it. Pick one direction per module.
- **Mixed-direction imports** — same file imports both `from "./mod"` and `from "./mod/internals"`. Never. One direction per dependency edge.

Enforced via Biome's `noRestrictedImports` rule in `biome.jsonc`, scoped to `src/`. The `patterns` list there is the source of truth for which directories are kept module barriers — adding a new kept barrel means adding a new entry to that list. Test files (`*.test.ts`) are exempt.

`src/cli.ts`'s `await import("./core/api/<feature>")` calls are a documented exception (see header comment in `src/core/api/index.ts`): they stay direct so `bun build --splitting` produces per-feature chunks.

### Skills

Team-shared development-agent skills live at `.agents/skills/<name>/`. Use `/create-skill` to add a new one. Developer-only skills (PR workflow, code comments) intentionally remain there: Apex scans `.claude/skills`, `.skills`, `skills`, `~/.agents/skills`, and `~/.pensar/skills` as runtime skill sources.

Before pull-request or merge-request work, read and follow `.agents/skills/pr/SKILL.md` (`/pr` in coding agents that discover repo `.agents` skills). It covers creating or updating PRs, preserving stack topology and formatting, babysitting CI, handling review or Bugbot findings, resolving conflicts, and performing explicitly authorized merges. The skill is the source of truth for the workflow; verify live GitHub state and operate on the latest head SHA.

When writing or editing comments, JSDoc, or TODOs, read and follow `.agents/skills/code-comments/SKILL.md` (`/code-comments` in coding agents that discover repo `.agents` skills). Comment only what the code cannot say; do not narrate mechanics or add ceremony.

### Gotchas

- **Every acquire needs a release on every path.** Streams, subprocesses, intervals, and listeners should be disposed on the error path too, not just the happy path — `finally` or `AbortSignal` are usually the cleanest way.
