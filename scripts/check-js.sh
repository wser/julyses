#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for file in browser/*.js sdk/src/*.js sdk/test/*.js examples/*.js; do node --check "$file"; done

# Reject the common brand misspelling in source and public documentation.
if grep -RniE 'jul[y]es' README.md api docs examples integrations native-adapter obsidian-adapter sdk browser crates; then
  echo 'Non-canonical JULYSES spelling detected.' >&2
  exit 1
fi
