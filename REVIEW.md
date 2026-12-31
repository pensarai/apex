# REVIEW.md

How to review a pull request in this repo, for people and for review agents. Claude Code Review, Devin Review and CodeRabbit read this file directly. Codex reaches it through the [Review guidelines](AGENTS.md#review-guidelines) section of `AGENTS.md`.

This file says what to look for and how to report it. The rules themselves live in [`AGENTS.md`](AGENTS.md) and the topic files in [`docs/agents/`](docs/agents/). Hold the change to those rules, and link the rule in a finding instead of restating it here.

## Assess the design before reviewing lines

Start at the real entry point. Trace the intended outcome through the owner of each decision, including who can recover from failure. Compare the proposed design with the simplest change to an existing owner that meets today's requirements. Then review individual lines against that assessment. Report only actionable findings.

- Would we keep the underlying mechanism even if the workaround handled every edge case? Check what the library already guarantees.
- For limits, summaries or repairs, trace what the next decision needs. Put the decisive fact just beyond the cutoff. Can the caller still reach it? If retrieval fails, can it distinguish an incomplete check from a negative result?

## What to report

- **Report only what the change introduces.** A defect in code the PR did not touch is out of scope. The exception is new code that makes an old defect reachable, depends on it, or ignores an existing contract. Then report it against the new line and name the old behavior it exposes.
- **Say how sure you are.** Mark a finding _verified_ when you traced both the defect and the path that triggers it. Mark it _theoretical_ when you did not.
- **Don't repeat the PR discussion.** Skip a finding already raised, fixed or declined in a thread, including resolved threads. Raise it again only with new evidence or when the fix does not cover it.
- **Skip what CI already enforces.** Biome, Prettier, `tsc`, knip, the tests, zizmor, the pin checks, `check:src-imports`, the osv gate and the image scan all fail the build on their own. Spend the review on what no check can see: intent, security, failure paths, concurrency and missing tests.
- **Skip praise, diff summaries and generic checklists.** Group symptoms with the same cause and fix into one finding.

## Severity

| Level | Meaning                                                                                                                                                                                |
| ----- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P1    | Must fix before merge. The change breaks its own core guarantee, opens a security hole, loses or corrupts data, crashes on a normal path, or leaks credentials or another user's data. |
| P2    | A real bug whose trigger is an edge case, a failure path or a race, or whose impact is limited.                                                                                        |
| P3    | A broken repo convention, unclear UX, a missing test for a minor path, or a cleanup.                                                                                                   |

A severity label doesn't change with how likely the code is to run today, and that includes code behind a feature flag.

## Code behind a feature flag

A flag here is any switch that turns behavior on or off, such as a config setting or an environment variable.

**Review flag-gated code to the same depth as code that ships on.** A PR that adds or changes behavior behind a default-off flag is the only review that code gets. Nobody reviews it again when the flag is turned on, so turning it on should need no further review.

- **Review the flag-on path as if it were live for every user.** Hold it to every check below: security, failure paths, cleanup, concurrency and tests. "It's behind a flag" or "only we turn it on" never lowers a finding's severity or makes it a follow-up.
- **Check the flag-off path too.** With the flag off, behavior must match the trunk exactly, including the data and files the code writes. A flag that changes a stored shape or a shared code path changes it for everyone. Check that such a change is additive and still works for data the flag-on path wrote, in case the flag is turned back off.
- **Check the gate itself.** The flag is read in one place, not re-checked in different shapes at each call site, and its default fits what it controls.
- **Tests cover the flag-on path.** A test suite that only runs the flag's default doesn't test the new behavior. Ask for tests that run with the flag on, and for one that shows the flag-off path is unchanged when the change touches shared code.
- **Flag "before enabling" debt.** A TODO, a "fine for now", a stub or a missing piece the code needs before the flag can go on is a finding. Ask the author to finish it in the PR or to name it in the PR body as a blocker for turning the flag on.
- **Review a flip as a launch.** A PR that changes a flag's default or removes the flag puts every PR that built the gated path in front of all users. Check that those PRs had tests for the flag-on path and that no "before enabling" blockers are still open. Say so in the review if you could not check.

## What to check

Open the topic file for each area the diff touches ([by topic and by path](AGENTS.md#topic-files)) and hold the change to it. The checks below are the ones no CI job catches.

**Architecture**

- A new feature or architectural change aligns with the [product decision records](decisions/index.md). One that contradicts a record is a finding.
- A new `index.ts` is a module barrel that passes the two-question test, cross-module imports go through it, and a new kept barrel adds its entry to `biome.jsonc` ([barrel files](AGENTS.md#barrel-files)).
- A change to what an agent does goes through the primitives it runs on and the PR names the one it changed; code written for one agent, one data type or one incident, or something new built beside a primitive that could have been used or improved, is a finding ([agents are configuration](AGENTS.md#non-negotiables), [changing what an agent does](docs/agents/agent-harness.md#changing-what-an-agent-does)).
- Trace callers to the owner of the rule. If a new workaround duplicates a fix, name the shared change and the caller that would otherwise diverge. For unnecessary complexity, show a simpler design that meets the current requirements ([working principles](AGENTS.md#working-principles)).
- Check that code handles deterministic decisions and consumes model judgments through a validated schema. Flag prose matching, redundant fields or parallel schemas when you can show how they cause ambiguity or drift.
- Finite sets are typed unions or enums, not free-form strings. A removed feature takes all its code paths with it ([code hygiene](AGENTS.md#code-hygiene)).

**Failure paths**

- Every acquire (stream, subprocess, interval, listener) is released on the error path too ([gotchas](AGENTS.md#gotchas)).
- When validation fails, has the agent already finished? Trace who receives the error and whether the agent can correct and resubmit within the remaining budget. An exception seen only by the caller after the run ends gives the agent no chance to recover. On the last step, verify final validation still rejects invalid output and surfaces the failure.
- Fail loud: check that skipped or incomplete work cannot be reported as complete.
- Trace one failed item alongside a successful one. Check that independent results survive, failed items are visible and a failed prerequisite stops dependent work ([working principles](AGENTS.md#working-principles)).

**Terminal UI**

- `src/tui/` changes follow [`tui.md`](docs/agents/tui.md): shared components and `DialogControls`, dialogs rather than routes for supplementary views, layouts that survive small terminals, theme-aware colors, stable React keys, and no state toggling in streaming callbacks.

**Supply chain**

- A new exception (`osv-scanner.toml`, `.grype.yaml`, a zizmor ignore) has a real reason and is not there just to get a check green ([osv gate](docs/agents/dependencies.md#vulnerable-dependencies--the-osv-gate), [image scan](docs/agents/docker-images.md#image-scanning--grype), [GitHub Actions](docs/agents/github-actions.md#github-actions--pinned-to-a-commit-sha)).
- A new dependency is justified, and a trusted one says why in the PR ([dependencies](docs/agents/dependencies.md#dependencies--exact-versions)).
- A download made at runtime pins its version, checks its hash before use and is listed under [pins Renovate cannot update](docs/agents/dependencies.md#pins-renovate-cannot-update) ([docker images](docs/agents/docker-images.md#docker-images--pinned-bases-and-checked-downloads)).
- A release change keeps `checksums.txt`, attestations and the npm publish as [`releases.md`](docs/agents/releases.md) requires.
- Nothing in the PR names an advisory from the daily scan that is still open ([daily scan](docs/agents/dependencies.md#advisories-in-what-is-already-merged--the-daily-scan)).

**Tests**

- Follow the affected CLI, TUI or exported API path. Would the test fail if the caller skipped the changed helper? Identify the input and observable result that would catch the regression.

**Scope**

- The PR does one thing: a refactor and a behavior change in one PR is a finding. Unrelated edits and hand-bumped dependency versions are findings ([working principles](AGENTS.md#working-principles), [Renovate](docs/agents/dependencies.md#upgrades--renovate)).
- A shortcut the PR takes is named in the PR body, with the long-term path ([working principles](AGENTS.md#working-principles)).
- Comments explain constraints the code cannot express ([Apex comment rules](AGENTS.md#skills)).

## Reporting

One comment per finding, anchored on a line the PR changed:

```markdown
**P1 · verified: <the defect, as one claim>.** <Why it happens, naming the code.> <The trigger, in one sentence.>

Fix: <concrete alternative, naming the existing owner when applicable>.
Test: <trigger and expected outcome for a behavioral finding>.
```

On a clean diff, post no comments. If a verdict is required, use one line.
