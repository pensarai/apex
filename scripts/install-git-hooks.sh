#!/usr/bin/env bash
# Points git at .githooks/ so every checkout and worktree runs the repo's hooks.
# Runs from `bun install` (prepare). Does nothing outside a git checkout
# (Docker builds) or in CI, and never displaces hooks a developer already runs:
# a core.hooksPath set at any scope, or active hooks in the default hooks dir.
# It never fails the install: a hook is a convenience, CI is the gate.
set -euo pipefail

[ -n "${CI:-}" ] && exit 0
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 0

current="$(git config --get core.hooksPath || true)"
[ "$current" = ".githooks" ] && exit 0
if [ -n "$current" ]; then
  echo "install-git-hooks: core.hooksPath is already '$current'; not installing .githooks/pre-commit. Call it from your own pre-commit hook to run both." >&2
  exit 0
fi

hooks_dir="$(git rev-parse --git-common-dir)/hooks"
# -L follows a symlinked hook to the file it points at.
active="$(find -L "$hooks_dir" -maxdepth 1 -type f -perm -u+x ! -name '*.sample' -print -quit 2>/dev/null || true)"
if [ -n "$active" ]; then
  echo "install-git-hooks: $hooks_dir has active hooks; not installing .githooks/pre-commit. Call it from your own pre-commit hook to run both." >&2
  exit 0
fi

if git config --local core.hooksPath .githooks 2>/dev/null; then
  echo "install-git-hooks: set core.hooksPath to .githooks; commits now run Biome and Prettier on staged files. To opt out for good (later installs leave it alone): git config --local core.hooksPath .git/hooks" >&2
else
  echo "install-git-hooks: could not set core.hooksPath (is .git read-only?); the pre-commit hook is not installed." >&2
fi
