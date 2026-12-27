#!/usr/bin/env bash
# Decides whether a native build job has anything to check, and writes native=true or false to
# $GITHUB_OUTPUT. Every push to main builds. A pull request builds when it changes a file, other
# than Markdown, that the native builds read: the app, the native module, the npm manifests and
# lockfile, the Node version, the native workflow or the CI scripts. With the argument transcript
# it also counts what the provider transcript a job replays is made from: the core and its tests,
# the engine's vectors, the scripts that record it, and the Vitest and base TypeScript configs; and
# the check of a native module's signatures with the core's verifier.
# It fails safe: an empty diff, a path git still quotes and a path holding a newline all build,
# and a git error fails the step instead of skipping the build.
# Usage: native-scope.sh [transcript]
set -euo pipefail

if [ "$GITHUB_EVENT_NAME" != "pull_request" ]; then
  echo "native=true" >> "$GITHUB_OUTPUT"
  exit 0
fi

list=$(mktemp)
trap 'rm -f "$list"' EXIT
# HEAD is the PR merge commit and HEAD^1 its base. --no-renames lists a rename's old path too.
# -z and core.quotepath=off give each path as it is, so a non-ASCII name is not quoted out of
# matching.
git -c core.quotepath=off diff --name-only -z --no-renames HEAD^1 HEAD > "$list"
changed=$(tr '\0' '\n' < "$list")
# A newline inside a path cannot be told from the separators once they are newlines.
newlines=$(tr -cd '\n' < "$list" | wc -c)
transcript=''
if [ "${1:-}" = "transcript" ]; then
  transcript='packages/core/|spec/engine/|scripts/native-vectors\.mjs$|scripts/provider-transcript[^/]*\.mjs$|scripts/native-signatures\.test\.mjs$|vitest\.config\.mjs$|tsconfig\.base\.json$|'
fi
inputs="^(apps/mobile/|packages/crypto-native/|${transcript}package\\.json$|package-lock\\.json$|\\.nvmrc$|\\.github/workflows/native\\.yml$|\\.github/scripts/|\")"
# grep -v fails when every line is Markdown, which leaves nothing to build.
code=$(grep -vE '\.md$' <<< "$changed" || true)
if [ -z "$changed" ] || [ "$newlines" -gt 0 ] || grep -qE "$inputs" <<< "$code"; then
  echo "native=true" >> "$GITHUB_OUTPUT"
else
  echo "native=false" >> "$GITHUB_OUTPUT"
  echo "Nothing the native builds read changed; skipping the build." >> "$GITHUB_STEP_SUMMARY"
fi
