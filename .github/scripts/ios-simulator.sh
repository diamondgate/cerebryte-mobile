#!/usr/bin/env bash
# Prints the id of an available iPhone simulator on the oldest iOS runtime of 26.0 or later, the
# module's minimum, for xcodebuild's -destination "id=...". Fails when there is none, so the tests
# never run on an older runtime or silently not at all.
set -euo pipefail

# The single quotes hold JavaScript, whose ${...} is its own.
# shellcheck disable=SC2016
xcrun simctl list devices available --json | node -e '
const { devices } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const candidates = Object.entries(devices)
  .map(([runtime, list]) => ({
    version: (/\.iOS-(\d+)-(\d+)/.exec(runtime) ?? []).slice(1).map(Number),
    device: list.find((device) => device.name.startsWith("iPhone")),
  }))
  .filter(({ version, device }) => version.length === 2 && version[0] >= 26 && device)
  .sort((a, b) => a.version[0] - b.version[0] || a.version[1] - b.version[1]);
if (candidates.length === 0) {
  console.error("No iPhone simulator on iOS 26.0 or later is available.");
  process.exit(1);
}
const [{ version, device }] = candidates;
console.error(`Testing on ${device.name}, iOS ${version.join(".")}`);
console.log(device.udid);
'
