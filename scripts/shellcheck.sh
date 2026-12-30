#!/usr/bin/env bash
# Runs shellcheck on every tracked shell script: each *.sh, and any other file whose
# shebang names sh, bash, dash or ksh, directly from any directory or through env.
# CI's shell-and-workflow-lint job runs this.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

env_option='((-S|-i|--ignore-environment)[[:space:]]+|--split-string(=|[[:space:]]+))'
shebang="^#![[:space:]]*([^[:space:]]*/)?(env[[:space:]]+${env_option}*)?(ba|da|k)?sh([[:space:]]|$)"
files=()
while IFS= read -r -d '' file; do
  if [[ "$file" == *.sh ]]; then
    files+=("$file")
  elif [ -f "$file" ] && [ ! -L "$file" ]; then
    first=''
    IFS= read -r first <"$file" || true
    [[ "$first" =~ $shebang ]] && files+=("$file")
  fi
done < <(git ls-files -z)

shellcheck --severity=warning "$@" -- "${files[@]}"
