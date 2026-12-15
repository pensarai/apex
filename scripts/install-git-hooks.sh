#!/usr/bin/env bash
# Installs the pre-commit hook: a fixed shim in the repository's shared hooks dir
# that, at commit time, runs the checked-out tree's scripts/pre-commit.ts and
# nothing else. Runs from `bun install` (prepare). Does nothing outside a git
# checkout (Docker builds) or in CI, and never displaces a hook a developer already
# runs: a core.hooksPath set at any scope, or a pre-commit hook it did not write.
# It never fails the install: a hook is a convenience, CI is the gate.
#
# Trust model: git runs only hooks in the hooks dir, never a file a branch carries,
# so checking out a branch runs none of its code. Committing on a branch runs that
# branch's scripts/pre-commit.ts, the same trust as running its `bun install`.
set -euo pipefail

[ -n "${CI:-}" ] && exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0

marker='# Installed by scripts/install-git-hooks.sh.'
hooks_dir="$(git rev-parse --path-format=absolute --git-common-dir)/hooks"
hook="$hooks_dir/pre-commit"

# Earlier installs pointed core.hooksPath at the tree's .githooks/, which runs
# whatever hooks a checked-out branch carries. Move those clones to the shim.
if [ "$(git config --local --get core.hooksPath || true)" = ".githooks" ]; then
  if ! git config --local --unset core.hooksPath 2>/dev/null; then
    echo "install-git-hooks: could not remove core.hooksPath=.githooks (is .git read-only?); the pre-commit hook is not installed." >&2
    exit 0
  fi
  echo "install-git-hooks: removed core.hooksPath=.githooks, which ran the hooks of whatever branch was checked out." >&2
fi

current="$(git config --get core.hooksPath || true)"
if [ -n "$current" ]; then
  echo "install-git-hooks: core.hooksPath is already '$current'; not installing the pre-commit hook. Run scripts/pre-commit.ts from your own pre-commit hook to run both." >&2
  exit 0
fi

if { [ -e "$hook" ] || [ -L "$hook" ]; } && ! { [ ! -L "$hook" ] && grep -qxF "$marker" "$hook"; }; then
  echo "install-git-hooks: $hook is not ours; leaving it. Run scripts/pre-commit.ts from it to run both." >&2
  exit 0
fi

shim="#!/usr/bin/env bash
$marker
# Rerun the installer to update this file. It runs the checked-out tree's
# scripts/pre-commit.ts; the installer describes the trust model.
set -euo pipefail
top=\"\$(git rev-parse --show-toplevel)\"
# A branch from before the hook, or one that removed it.
[ -f \"\$top/scripts/pre-commit.ts\" ] || exit 0
if ! command -v bun >/dev/null 2>&1; then
  echo \"pre-commit: bun is not on PATH; skipping lint and format (CI still runs them).\" >&2
  exit 0
fi
if [ ! -d \"\$top/node_modules\" ]; then
  echo \"pre-commit: dependencies are not installed here (run \\\`bun install\\\`); skipping lint and format (CI still runs them).\" >&2
  exit 0
fi
# --no-install: a missing package fails loudly instead of Bun fetching one at an unpinned version.
exec bun --bun --no-install \"\$top/scripts/pre-commit.ts\"
"

fresh=1
[ -e "$hook" ] && fresh=0
temporary="$hook.install-$$"
if mkdir -p "$hooks_dir" 2>/dev/null &&
  printf '%s' "$shim" >"$temporary" 2>/dev/null &&
  chmod 755 "$temporary" && mv -f "$temporary" "$hook"; then
  if [ "$fresh" = 1 ]; then
    # The absolute hooks dir keeps the other hooks running in linked worktrees,
    # where a relative .git/hooks does not exist.
    echo "install-git-hooks: installed $hook; commits now run the lint and format fixes of scripts/pre-commit.ts on staged files. To opt out for good (later installs leave it alone): rm '$hook' && git config --local core.hooksPath '$hooks_dir'" >&2
  fi
else
  rm -f "$temporary"
  echo "install-git-hooks: could not write $hook (is .git read-only?); the pre-commit hook is not installed." >&2
fi
