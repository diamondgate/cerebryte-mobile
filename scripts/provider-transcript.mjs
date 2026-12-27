// The provider transcript: what the core's tests asked of the test providers with fixed inputs, and
// what each call gave. Shared by the Vitest setup that records it and by native-vectors.mjs, which
// writes it for the native providers' tests to replay.
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { URL } from 'node:url';

/** Set to a directory to record: each test file writes its calls there as one JSON array. */
export const RECORD_DIR_VARIABLE = 'CEREBRYTE_PROVIDER_TRANSCRIPT_DIR';

/**
 * Where native-vectors.mjs writes the transcript: for the iOS tests, and as an asset of the Android
 * instrumentation tests. Git ignores both.
 */
export const transcriptUrls = [
  new URL('../packages/crypto-native/ios/Tests/provider-transcript.json', import.meta.url),
  new URL(
    '../packages/crypto-native/android/src/androidTest/assets/provider-transcript.json',
    import.meta.url,
  ),
];

/** Every call the test files of one run recorded, read from `dir`. */
export function readRun(dir) {
  return readdirSync(dir)
    .filter((name) => name.endsWith('.json'))
    .flatMap((name) => JSON.parse(readFileSync(join(dir, name), 'utf8')));
}

/**
 * The calls every run recorded alike, each once, in a stable order. A call on a fresh key, on
 * random bytes or on the clock differs between runs, so what remains is what the vectors and the
 * tests' fixed inputs fix, with the answer the test providers gave.
 */
export function fixedEntries(runs) {
  if (runs.length < 2) throw new RangeError('fixedEntries: compare at least two runs');
  const [first, ...rest] = runs.map((entries) => new Set(entries.map((e) => JSON.stringify(e))));
  return [...first]
    .filter((key) => rest.every((run) => run.has(key)))
    .sort()
    .map((key) => JSON.parse(key));
}

/** How many entries there are of each method, in method order. */
export function countByMethod(entries) {
  const counts = {};
  for (const { method } of entries) counts[method] = (counts[method] ?? 0) + 1;
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => (a < b ? -1 : 1)));
}
