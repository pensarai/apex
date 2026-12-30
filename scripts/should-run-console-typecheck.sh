#!/usr/bin/env bash
set -euo pipefail

seen=false
while IFS= read -r path || [[ -n "$path" ]]; do
  seen=true
  case "$path" in
    *.test.ts|*.test.tsx|*.spec.ts|*.spec.tsx) ;;
    src/*|scripts/*|.github/workflows/integration-ci.yml)
      echo should_run=true
      exit 0
      ;;
    docs/*|fern/*|decisions/*|container/*|.agents/*|.agent-instructions/*|.vscode/*|.github/*) ;;
    *.md|LICENSE|.gitignore|.prettierignore|.prettierrc*|biome.json*|knip.json*|osv-scanner.toml|.grype.yaml|vitest.config.*) ;;
    *)
      echo should_run=true
      exit 0
      ;;
  esac
done

if [[ "$seen" == true ]]; then
  echo should_run=false
else
  echo should_run=true
fi
