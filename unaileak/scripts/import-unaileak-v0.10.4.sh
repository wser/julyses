#!/usr/bin/env bash
# Import the checksum-verified upstream archive for JULYSES ASAAI v0.10.4-dev.
# Run from the repository root after checking out integration/unaileak-v0.10.4-structure.
set -euo pipefail

EXPECTED_SHA256="d2233ac1f306f33f1526f45e21b056f59e3c480f3482b5f8e8732f459295cf06"
ARCHIVE="${1:-}"
if [[ -z "$ARCHIVE" || ! -f "$ARCHIVE" ]]; then
  echo "Usage: $0 /path/to/Unaileak-ASAAI-Web-v0.10.4-dev-source.zip" >&2
  exit 2
fi

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "Run this script from inside a clone of wser/julyses." >&2
  exit 2
}
cd "$ROOT"

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
else
  ACTUAL_SHA256="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
fi
[[ "$ACTUAL_SHA256" == "$EXPECTED_SHA256" ]] || {
  echo "Archive SHA-256 mismatch; refusing import." >&2
  echo "Expected: $EXPECTED_SHA256" >&2
  echo "Actual:   $ACTUAL_SHA256" >&2
  exit 3
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
while IFS= read -r entry; do
  case "$entry" in
    /*|..|../*|*/../*|*/..) echo "Unsafe archive path: $entry" >&2; exit 6 ;;
    project/*) ;;
    *) echo "Unexpected archive root: $entry" >&2; exit 6 ;;
  esac
done < <(unzip -Z1 "$ARCHIVE")
unzip -q "$ARCHIVE" -d "$TMP"

PROJECT="$TMP/project"
[[ -f "$PROJECT/source/go.mod" ]] || { echo "Missing project/source/go.mod" >&2; exit 4; }
[[ -f "$PROJECT/source/cmd/unaileak/main.go" ]] || { echo "Missing Unaileak entry point" >&2; exit 4; }
[[ -f "$PROJECT/packaging/BUILD-ALL.sh" ]] || { echo "Missing packaging build script" >&2; exit 4; }

MODULE="$(awk '$1 == "module" { print $2; exit }' "$PROJECT/source/go.mod")"
[[ "$MODULE" == "unaileak" ]] || { echo "Unexpected Go module: $MODULE" >&2; exit 5; }

mkdir -p unaileak/source unaileak/packaging
cp -a "$PROJECT/source/." unaileak/source/
cp -a "$PROJECT/packaging/." unaileak/packaging/
cp "$PROJECT/README-WEB.md" unaileak/README-WEB.md
cp "$PROJECT/README-LAUNCHERS.md" unaileak/README-LAUNCHERS.md
cp "$PROJECT/CHANGELOG-WEB.md" unaileak/CHANGELOG-WEB.md
cp "$PROJECT/BUILD-VERIFICATION.md" unaileak/UPSTREAM-BUILD-VERIFICATION.md

echo
echo "JULYSES ASAAI upstream source copied and SHA-256 verified."
echo "Review the imported files before committing."
echo
git status --short
echo
echo "Upstream identifiers are preserved. Review the diff before committing this staging import."
