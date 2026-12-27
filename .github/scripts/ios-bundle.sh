#!/usr/bin/env bash
# Bundles the JavaScript for iOS as a release build would, with the app's Metro and Babel, and
# fails if either bundle fails: the app's, and one whose entry is the native module's package.
# The app does not import the package yet, so only the second bundles the package's code, which
# Babel may refuse where TypeScript and Vitest accept it. Writes nothing outside <output directory>.
# Run from apps/mobile. Usage: ios-bundle.sh <output directory>
set -euo pipefail

output=$1
mkdir -p "$output/app" "$output/crypto-native"
npx expo export --platform ios --clear --output-dir "$output/app"
npx expo export:embed --platform ios --dev false \
  --entry-file ../../packages/crypto-native/src/index.ts \
  --bundle-output "$output/crypto-native/main.jsbundle" --assets-dest "$output/crypto-native"
