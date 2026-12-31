# AGENTS.md

**This is the root instruction file for every coding agent working in this repo.** `CLAUDE.md` is a symlink to it, so Claude Code, Cursor, Codex and anything else that looks for one name or the other all load the same rules. Rules for one area or one kind of change live in `docs/agents/`, listed under [Topic files](#topic-files). Add a rule once, in the file for its topic; never copy it into a second file.

**Pensar contributors: check [team skills](#skills) at session start.** If they aren’t set up or you can’t load a required skill, tell the user immediately. Check whether you can read [pensar-x/team-skills](https://github.com/pensar-x/team-skills). If so, offer [isolated setup](#skills). Otherwise, ask the user for read access or a current local checkout. Never ask for tokens. Name any blocked step and continue independent work. Public contributors skip this check and use [CONTRIBUTING.md](CONTRIBUTING.md).

## Repo contract

The facts shared skills and agents read to work in this repo.

| Key        | Value                                                                                                                                                                                                                                     |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trunk      | `canary`, the default branch. PRs branch from and target it; each push to it publishes a prerelease. Releases publish from `release`.                                                                                                     |
| Bootstrap  | `bun install`, with Bun on `PATH` (see [Environment](#environment))                                                                                                                                                                       |
| Validation | `bun run test`, `bun run tsc`, `bun run lint`, `bun run format:check`, from the repo root. Add `bun run test:tui` for `src/tui/` changes, `bun run knip` for dependency or export changes, `bun run build` for CLI or build-path changes. |
| Format     | `bun run format` (Biome on JS/TS/JSON/CSS, Prettier on Markdown/YAML)                                                                                                                                                                     |
| Worktrees  | `../apex-worktrees/<branch>` beside the main checkout, with each `/` in the branch name replaced by `-`. Never inside the repo.                                                                                                           |
| Issues     | GitHub issues in `pensarai/apex` (see [CONTRIBUTING.md](./CONTRIBUTING.md)). PRs link one with `Fixes #N` only when they complete it.                                                                                                     |
| Review     | [`REVIEW.md`](REVIEW.md): what reviewers and review agents check and how they report it                                                                                                                                                   |
| PR rules   | [Apex pull requests](#apex-pull-requests) and [contributor skills](#skills) apply even when using shared skills.                                                                                                                          |

## Non-negotiables

**Agents are configuration. Any change to what an agent does, whether a fix, a new capability or an improvement, goes through the primitives it runs on (its prompt, the compaction prompt, context management, a tool, a skill or a general harness capability), never through code written for one agent, one data type or one incident.** For a fix, read the run before you decide what is wrong; for new work, check whether an existing primitive already expresses it. Name the primitive you changed in the PR. How: [Changing what an agent does](docs/agents/agent-harness.md#changing-what-an-agent-does).

The rules that keep getting re-decided, and where the detail lives. Each is enforced by a check or by a documented contract; read the linked section before working in that area.

|                                                                                                                                                                                                          |                                                                                                 |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| **Actions pinned to a SHA, images to a digest, jobs least-privilege**; `zizmor` enforces it                                                                                                              | [GitHub Actions](docs/agents/github-actions.md#github-actions--pinned-to-a-commit-sha)          |
| **Dependencies are declared at an exact version**; `check:dependency-pins` enforces it                                                                                                                   | [Dependencies](docs/agents/dependencies.md#dependencies--exact-versions)                        |
| **Upgrades come from Renovate**: no hand bumps in feature PRs, no bypassing the 7/14-day wait, a human merges every bot PR                                                                               | [Upgrades — Renovate](docs/agents/dependencies.md#upgrades--renovate)                           |
| **No PR adds a critical, high or malware advisory**; exceptions need a reason                                                                                                                            | [Vulnerable dependencies](docs/agents/dependencies.md#vulnerable-dependencies--the-osv-gate)    |
| **An advisory in merged code fails the daily scan's run**; it is public, so it shows only counts: fix or accept the finding without naming it                                                            | [Daily scan](docs/agents/dependencies.md#advisories-in-what-is-already-merged--the-daily-scan)  |
| **Dockerfiles pin every input**: images by digest, downloads only through `ADD --checksum`; `check:dockerfile-pins` enforces it                                                                          | [Docker images](docs/agents/docker-images.md#docker-images--pinned-bases-and-checked-downloads) |
| **Every image a PR changes is scanned**: a fixable critical or high fails it; exceptions in `.grype.yaml`                                                                                                | [Image scanning](docs/agents/docker-images.md#image-scanning--grype)                            |
| **Every release ships `checksums.txt` and attestations**; npm publishes only from the release workflows, with provenance                                                                                 | [Releases](docs/agents/releases.md#releases--verifiable-assets-and-npm-provenance)              |
| **Before you add or change an agent, an agent type, an agent capability or feature, a tool, a skill or the harness, read [`docs/agents/agent-harness.md`](docs/agents/agent-harness.md) and follow it.** | [Changing what an agent does](docs/agents/agent-harness.md#changing-what-an-agent-does)         |
| **Module barrels, not folder barrels**; cross-module imports go through the barrel, and Biome's `noRestrictedImports` enforces the list                                                                  | [Barrel files](#barrel-files)                                                                   |
| **Link dependent stacks natively; keep parallel PRs independent.**                                                                                                                                       | [Apex pull requests](#apex-pull-requests)                                                       |
| **`src/` imports only `src/`, packages and `package.json`**, so a consumer can ship `src/` alone; `check:src-imports` enforces it                                                                        | [`check-src-imports.ts`](scripts/check-src-imports.ts)                                          |

## Topic files

Rules that apply to one area or one kind of change live in `docs/agents/<topic>.md`, one file per topic, and each file opens with a line saying when it applies. Not in nested `AGENTS.md` files. **Before you change an area, open its topic file and follow it.** Nothing loads these files for you: agent tools read instruction files differently and there is no standard, so this index is how you find them. The non-negotiables above stay in this file so they are always loaded; the topic file holds the detail, and this file still applies everywhere. Look a change up by topic or by the paths it touches, and open every file that matches.

**By topic**

| Topic                                                                   | File                                                 |
| ----------------------------------------------------------------------- | ---------------------------------------------------- |
| Terminal UI: dialogs, views, layout, colors, streaming display          | [`tui.md`](docs/agents/tui.md)                       |
| Agents, the harness, tools and skills                                   | [`agent-harness.md`](docs/agents/agent-harness.md)   |
| GitHub Actions                                                          | [`github-actions.md`](docs/agents/github-actions.md) |
| Releases: checksums, attestations, npm provenance, the Homebrew formula | [`releases.md`](docs/agents/releases.md)             |
| Docker images and the image scan                                        | [`docker-images.md`](docs/agents/docker-images.md)   |
| Dependencies, Renovate upgrades and the osv gate                        | [`dependencies.md`](docs/agents/dependencies.md)     |

**By path**

| Changing                                                                                                                                                                                      | Open                                                                                           |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `src/tui/`                                                                                                                                                                                    | [`tui.md`](docs/agents/tui.md)                                                                 |
| `src/core/agents/`, `src/core/harness/`, `src/core/registry/`, `src/core/tools/`, `src/core/skills/`, a workflow in `src/core/workflows/` that runs an agent, a run helper in `src/core/api/` | [`agent-harness.md`](docs/agents/agent-harness.md)                                             |
| `.github/`                                                                                                                                                                                    | [`github-actions.md`](docs/agents/github-actions.md)                                           |
| `.github/workflows/release.yml`, `.github/workflows/prerelease.yml`                                                                                                                           | [`releases.md`](docs/agents/releases.md), [`github-actions.md`](docs/agents/github-actions.md) |
| A `Dockerfile`, `Dockerfile.*` or `*.Dockerfile`, a file one copies in, `.grype.yaml`, `scripts/image-scan.ts`                                                                                | [`docker-images.md`](docs/agents/docker-images.md)                                             |
| `package.json`, `bun.lock` or another lockfile, `bunfig.toml`, `osv-scanner.toml`, `.github/renovate.json5`, a `# renovate:` comment or a pinned download                                     | [`dependencies.md`](docs/agents/dependencies.md)                                               |

## Working in this repo

### Overview

Pensar Apex is an AI-powered penetration testing CLI tool with a terminal UI (TUI). Single-package TypeScript project using Bun as the runtime and package manager.

For the rationale behind every major product and architecture decision (why TUI, why `/pentest` vs `/operator`, why the swarm/sub-agent architecture, etc.), see **[decisions/](./decisions/index.md)**. When proposing new features or making architectural decisions, consult these records to ensure changes align with the product direction.

### Working principles

Bias to caution over speed on non-trivial work. Use judgment on trivial tasks.

**Think before coding.** State assumptions. If uncertain, ask. Present alternatives when ambiguous. Stop when confused — name what's unclear.

**Choose the simplest design that meets today's requirements.** Trace callers to the code that owns the rule and extend it there. Similar-looking code can stay separate when it serves different rules. If the same failure keeps needing patches in different callers, refactor the shared owner before adding another workaround.

**Surgical changes.** Touch only what you must. Don't "improve" adjacent code, comments, or formatting. Don't refactor what isn't broken. Match existing style. Surgical means the smallest change at the right layer: for an agent, that is the primitive it runs on, not the call site that noticed the problem.

**Separate refactoring from feature work.** A change is either "make existing code better" or "add new behavior" — not both. If you need to refactor to land a feature cleanly, ship the refactor first.

**Fix the root cause.** Before adding safeguards, ask whether to change or remove the mechanism causing the failure. Check what the underlying library already guarantees. For changes to core agent behavior, compare established implementations and explain material differences. If the full fix needs several PRs, name what each step resolves and what remains.

**Preserve what the caller needs.** Could omitted or altered information change the result? A preview can offer details on demand. If every item matters, process the full set in pages or as a stream. If evidence is missing, give the caller or agent with the relevant context a chance to supply it. Otherwise report what remains unknown. Never guess or present a partial result as complete.

**Test first, then prove it end to end.** Before changing code, reproduce the failure and write a test that fails without the fix. Before a fix is pushed for review, run the affected flow end to end: the CLI against a real test target, and, for code the console runs, a personal console dev stage with its `packages/apex` submodule on your branch. Put the results in the PR's Test Plan (run or job IDs, the logs that show the outcome). A small fix may skip deployed-stage E2E when focused regression tests fully cover the changed behavior and no live integration is needed to verify it (for example, adding a log field or accepting an optional field in a parser). The PR's Test Plan must state why the deploy was skipped. If nothing can exercise another change end to end, explain that limitation in the Test Plan.

**Goal-driven execution.** Define success, loop until verified. Don't blindly follow steps.

**Make decisions explicit.** Code owns routing, retries, security checks and deterministic transforms. When a caller needs model judgment, ask for a structured decision. Reuse the boundary schema, request only fields the consumer needs and derive known values in code. Never infer a decision from prose or regex matches.

**Give the agent a chance to correct invalid output.** While budget remains, return the invalid field, failed constraint and how to correct it through the existing validation path. Enforce the same checks before accepting the final result, even on the last step. Report incomplete work explicitly.

**Isolate recoverable failures.** When items are independent, preserve successful results and report which items failed and why. Stop when a shared prerequisite fails or continuing would be unsafe.

**Surface conflicts, don't average them.** Two contradicting patterns? Pick one (more recent / more tested). Explain why. Flag the other for cleanup. Don't blend.

**Read before you write.** Read exports, immediate callers, shared utilities before adding code. "Looks orthogonal" is dangerous.

**Test the rule through the entry point callers use.** Exercise the affected CLI command, TUI action or exported API. Assert the observable outcome so the test fails if the real path bypasses the fix.

**Checkpoint after every significant step.** Summarize what's done, what's verified, what's left. If you lose track, stop and restate.

**Match the codebase's conventions, even if you disagree.** Conformance > taste. If a convention seems harmful, surface it — don't fork silently.

**Fail loud.** Never report silently skipped work as complete.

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

A pre-commit hook runs Biome's fixer (`biome check --write`) and Prettier on the staged files and re-stages them, so a commit never carries what `bun run format` would fix. It blocks only on errors no fixer resolves; fix them rather than committing with `--no-verify`. It is a head start, not a substitute for the validation commands. `bun install` installs it (`scripts/install-git-hooks.sh`, from `prepare`) as a fixed shim in the repository's shared hooks dir, which runs the checked-out tree's `scripts/pre-commit.ts` at commit time. Git never runs a hook file that a branch carries, so checking out a branch runs none of its code. Committing on a branch runs that branch's `scripts/pre-commit.ts`, the same trust as running `bun install` on it.

### Testing notes

- Unit tests (`src/core/installation/`, `src/core/findings/`, `src/core/credentials/`) and AI stream tests (`src/core/ai/ai.test.ts`) run without API keys.
- Integration tests (the `describe.skip` suites in `src/tests/`, and `src/core/api/attackSurface.test.ts`) require an `ANTHROPIC_API_KEY` (or other AI provider key) and make real network calls to external services (the default test timeout is two minutes; some tests set longer). They are currently skipped via `describe.skip` because they depend on a live staging server and LLM API calls.
- Some auth tests also require `TEST_AUTH_USERNAME` and `TEST_AUTH_PASSWORD` environment variables.
- Tests use vitest with the `node` environment and a 120-second default timeout (see `vitest.config.ts`).
- When making code changes, always run `bun run test` — all tests should pass (or be skipped) before committing.

### Key directories

- `src/core/agents/<name>/` — One folder per agent: its config, prompts and task builder (see [`agent-harness.md`](docs/agents/agent-harness.md))
- `src/core/harness/` — Builds, spawns and runs every agent from its config
- `src/core/registry/` — `AgentConfig` and the tool, skill and agent registries
- `src/core/tools/` — Tool implementations and the tool registry with its metadata
- `src/core/skills/` — Built-in skills (`<slug>/SKILL.md`) and the skill loader
- `src/core/attack-surface/` — Attack surface schemas, recon updates and the recon toolset
- `src/core/ai/` — AI SDK wrappers and streaming utilities
- `src/core/api/` — Public API surface for running agents
- `src/core/auth/` — Centralized Pensar Console authentication (device flow, tokens, HMAC signing, workspaces)
- `src/core/credentials/` — Credential management
- `src/core/findings/` — Vulnerability findings registry and the finding judge
- `src/core/workflows/` — Multi-step runs (pentest, whitebox attack surface, endpoint documentation) built on the agents
- `src/core/session/` — Session management
- `src/lib/cvss/` — CVSS scoring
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
- **vulnerable-dependencies** — the osv gate (PRs only; see [`dependencies.md`](docs/agents/dependencies.md#vulnerable-dependencies--the-osv-gate))
- **zizmor** — static analysis of the workflows themselves
- **shell-and-workflow-lint** — actionlint on every workflow and shellcheck on every shell script (see [`github-actions.md`](docs/agents/github-actions.md))

The **Image scan** workflow (`.github/workflows/image-scan.yml`, PRs only) builds and scans each container image a PR changes; see [`docs/agents/docker-images.md`](docs/agents/docker-images.md).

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

Pensar contributors use **pensar-pr**, **pensar-stack**, **pensar-code-comments** and **pensar-create-skill** when applicable. Public contributors can work directly from [CONTRIBUTING.md](CONTRIBUTING.md), the [repo contract](#repo-contract) and the rules below. No private installation is required.

Use a separate `pensar-x/team-skills` checkout by skill name, or install in an isolated contributor home that never runs Apex. A global install in an Apex user's home exposes real directories under `~/.agents/skills` as runtime user skills. Verify discovery from the coding agent's environment before relying on the shared workflows.

- For changes to agent behavior and their review, follow the local [harness-composability checklist](.agents/skills/harness-composability/SKILL.md).
- Keep Apex-specific contributor skills in `.agents/skills/<name>/SKILL.md`. Allowlist public ones in `.gitignore` and link them here. Keep shared workflows out of the checkout. Never install or link contributor skills into [runtime search paths](src/core/skills/scanner.ts) (`.claude/skills`, `.skills`, `skills`, `~/.agents/skills`, `~/.pensar/skills`). The existing specialist alias relies on the scanner skipping symlinks.
- Explain non-obvious constraints beside the affected code, including why an empty `catch` is safe. Keep comments short and current. Reserve JSDoc for contracts types cannot express. A TODO names the reason for deferral and the condition for removal.

### Apex pull requests

- **GitHub:** Agents use `gh api` (REST or GraphQL) for reads and writes, except `gh stack link`. Resolve the repo from `origin`. Check live head and base refs, SHAs and stack metadata before editing. Preserve `CURSOR_SUMMARY` and `codesmith:footer` regions byte-for-byte.
- **Scope:** Describe the full delta against the actual base, link the relevant issue or say `No linked issue`, and record validation results in the [PR template](.github/pull_request_template.md). Changes under `src/core/{agents,harness,registry,tools,skills,ai}/` require `Primitive: <name> — <change>` or `Primitive: none — <reason>`. Harness changes also require `Harness research:` comparing Codex, OpenCode and Claude Code and explaining differences ([details](docs/agents/agent-harness.md#changing-what-an-agent-does)).
- **Topology:** Dependent PRs target `canary` then the preceding branch. Link or refresh with `gh stack link --base canary <bottom-PR> … <top-PR>` using numbers, and verify the order and bases. Review and merge bottom-up. Parallel PRs independently target `canary`; never link them. Refresh each against current `canary` before merge. Stop on mixed topology. Targeting `main`, retargeting a PR or changing topology requires an explicit request for that change.
- **Body:** Use `## Validation` for the test plan. For a series, prepend a `## Stack` note explaining dependencies and the same ordered table with the current row bold and marked `Current`. GET before and after PATCH; verify title, base, stack block and bot marker counts.
- **Refresh:** Rebase only from a clean isolated checkout matching the remote head. For a dependent child use `git rebase --onto <new-parent> <old-parent-sha> <child>`. Reconcile both sides of conflicts individually; verify `git ls-files -u` is empty and `git diff --check` passes. Publish an authorized rewrite only with `--force-with-lease=<branch>:<recorded-head-sha>` using the head inspected before rebasing. Stop if it moved. Never force-push `canary` or `main`.
- **Readiness:** Wait for the branch ref, PR head and native stack metadata to agree. Never PATCH a base to hurry convergence. Require known, conflict-free mergeability and green checks on that SHA: `lint / lint`, `dead-code / dead-code`, `typecheck / typecheck`, `test / test` (or all shards), `build / build`, other required checks and applicable `console-typecheck` and docs jobs when posted. For a requested outage rerun, retry the terminal workflow through the Actions API. Never duplicate an active run or push an empty commit.
- **Review:** Inspect completed Bugbot output when posted and all unresolved threads. Resolve only after a pushed fix with a SHA reply or an evidence-backed rebuttal. Leave unresolved disagreements open.
- **Merge:** Require explicit authorization for each merge or squash. Recheck the base, head, stack order, mergeability, checks, approvals and threads immediately before merging. Pass the inspected `sha` to the merge API. Stop on rejection; never bypass protections, enable auto-merge, close PRs or delete branches. Verify `merged: true` and that the merge commit reached the target before continuing.

### Review guidelines

Pensar contributors can use `pensar-code-review` from [team-skills](https://github.com/pensar-x/team-skills) for independent reviews. Use `pensar-review-cycle` or `pensar-stack-review-cycle` for bot feedback and CI iterations. Follow the [installation precautions](#skills). The local rules below apply without private access.

When you review a pull request in this repo, or are asked to, follow [`REVIEW.md`](REVIEW.md): what to report, the P1–P3 severities, how to review code behind a feature flag, and the comment format. It applies to every reviewer, Codex included.

### Gotchas

- **Every acquire needs a release on every path.** Streams, subprocesses, intervals, and listeners should be disposed on the error path too, not just the happy path — `finally` or `AbortSignal` are usually the cleanest way.
