#!/usr/bin/env bash
# Decides whether a native build job has anything to check, and writes native=true or false to
# $GITHUB_OUTPUT. Every push to main builds. A pull request builds when it changes a file, other
# than Markdown, that the native builds read: the app, the native module, the npm manifests and
# lockfile, the Node version, the native workflow or the CI scripts. An empty diff builds, and a
# git error fails the step instead of skipping the build.
set -euo pipefail

if [ "$GITHUB_EVENT_NAME" != "pull_request" ]; then
  echo "native=true" >> "$GITHUB_OUTPUT"
  exit 0
fi

# HEAD is the PR merge commit and HEAD^1 its base. --no-renames lists a rename's old path too.
changed=$(git diff --name-only --no-renames HEAD^1 HEAD)
inputs='^(apps/mobile/|packages/crypto-native/|package\.json$|package-lock\.json$|\.nvmrc$|\.github/workflows/native\.yml$|\.github/scripts/)'
# grep -v fails when every line is Markdown, which leaves nothing to build.
code=$(grep -vE '\.md$' <<< "$changed" || true)
if [ -z "$changed" ] || grep -qE "$inputs" <<< "$code"; then
  echo "native=true" >> "$GITHUB_OUTPUT"
else
  echo "native=false" >> "$GITHUB_OUTPUT"
  echo "Nothing the native builds read changed; skipping the build." >> "$GITHUB_STEP_SUMMARY"
fi
