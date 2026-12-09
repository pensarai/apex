# GitHub Actions

**When this applies:** changing anything under `.github/` — workflows, composite actions or `zizmor.yml`. Indexed from the root [`AGENTS.md`](../../AGENTS.md), which still applies.

## GitHub Actions — pinned to a commit SHA

A tag such as `@v4` can be repointed by whoever controls the action's repository, and the next run then executes their code with this repository's release credentials. So nothing a workflow runs is referenced by a movable name. The `zizmor` job in `.github/workflows/ci.yml` enforces this on every PR (config: `.github/zizmor.yml`).

- **Actions are pinned to a full commit SHA with the full version in a comment**: `uses: owner/repo@<40-character SHA> # v4.2.2`. This includes GitHub's own `actions/*`. The comment must be the release the SHA belongs to (`# v4` is rejected); upgrade tooling and the advisory check read the version from it.
- **Container images** (`container:`, `services.*.image`, `docker://`) carry a digest: `name:tag@sha256:<digest>`.
- **Bun is installed at one exact version**: every `oven-sh/setup-bun` step sets `bun-version` to the same exact release (`bun-version: 1.4.5`), never `latest` or a range. Change all of them together, to a release at least 7 days old, then bump the hand-bumped Bun pin in [Pins Renovate cannot update](dependencies.md#pins-renovate-cannot-update) to match.
- **Find the SHA from the release tag**: `gh api repos/<owner>/<repo>/git/ref/tags/<tag> --jq .object`. When `.type` is `tag`, follow it with `gh api repos/<owner>/<repo>/git/tags/<sha> --jq .object.sha`. Pin a release that has been out for at least 7 days.
- **Reach for `gh` or a few lines of shell before adding a third-party action.** Every action is code that runs with the job's token.
- **Check locally** with `zizmor --pedantic --strict-collection .` (`brew install zizmor`). Set `GH_TOKEN` to include the checks that need the GitHub API.
- **Permissions start empty.** Every workflow sets `permissions: {}`, and each job lists only what it uses. Each write, `id-token` or non-`contents` grant carries a comment saying what needs it: `contents: write # creates the release and its tag`.
- **Expressions never go inside a script.** Pass `${{ … }}` values to `run:` steps through `env:` and quote them (`"$VERSION"`). Default variables like `$GITHUB_EVENT_NAME` and `$GITHUB_SHA` are already in the environment.
- **Checkouts set `persist-credentials: false`** unless a later step runs git against the remote. Prefer `gh api` or `gh release` for tags and releases, which need no saved credential.
- **In-repo actions and workflows use the self-repository form**, `uses: $/.github/workflows/build.yml`, not `./`. An action that runs files from the checkout stays `./`, with an inline ignore saying why.
- **CI workflows set a `concurrency` group** that cancels superseded PR runs. A workflow where every event must run (a release, a publish, an event handler) uses a shared group with `queue: max`, so runs go one at a time and none is dropped. Without `queue: max` a group keeps only one pending run and cancels the older one, so `cancel-in-progress: false` alone is not a queue.
- **PRs run zizmor offline; the online audits run every morning.** A new advisory on a pinned action must not turn every PR red, so `ci.yml` sets `online-audits: false`. `security-scan.yml` runs zizmor with its online audits (known-vulnerable actions, impostor commits, version comments that do not match their SHA) from the pinned release binary in the daily scan, where a finding fails the run (see [`dependencies.md`](dependencies.md#advisories-in-what-is-already-merged--the-daily-scan)). Apex is public, so that run only counts findings; see them with `GH_TOKEN=$(gh auth token) zizmor --pedantic --strict-collection .`. A flagged action is fixed by opening its update from Renovate's dependency dashboard.
- **Never disable an audit or add an ignore to get a check green.** Each ignore in `.github/zizmor.yml` or inline `# zizmor: ignore[...]` comment says why the finding is safe. A new one needs the same, and a review. Otherwise fix the finding, or ask.
