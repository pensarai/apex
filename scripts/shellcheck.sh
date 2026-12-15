#!/usr/bin/env bash
# Runs shellcheck on every tracked shell script: each *.sh, and any other file whose
# shebang names sh, bash, dash or ksh. CI's shell-and-workflow-lint job runs this.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

shebang='^#!(/usr)?/bin/(env +)?(ba|da|k)?sh([[:space:]]|$)'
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
