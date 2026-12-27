// Writes provider-transcript.json for the native providers' tests to replay, to
// packages/crypto-native/ios/Tests and packages/crypto-native/android/src/androidTest/assets: runs
// the tests twice, recording each run's provider calls, and keeps the calls both runs made alike.
// Fails if either run fails.
// Usage: npm run vectors:native
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import process from 'node:process';
import { fileURLToPath, URL } from 'node:url';
import {
  countByMethod,
  fixedEntries,
  readRun,
  RECORD_DIR_VARIABLE,
  transcriptUrls,
} from './provider-transcript.mjs';

const RUNS = 2;
const root = fileURLToPath(new URL('..', import.meta.url));
const vitest = fileURLToPath(new URL('../node_modules/vitest/vitest.mjs', import.meta.url));

const runs = [];
for (let run = 1; run <= RUNS; run++) {
  const dir = mkdtempSync(join(tmpdir(), 'provider-transcript-'));
  try {
    process.stdout.write(`Recording run ${run} of ${RUNS}\n`);
    const { status, error } = spawnSync(process.execPath, [vitest, 'run', '--reporter=dot'], {
      cwd: root,
      stdio: 'inherit',
      env: { ...process.env, [RECORD_DIR_VARIABLE]: dir },
    });
    if (error) throw error;
    if (status !== 0) {
      process.stderr.write(`The tests failed in run ${run}; no transcript written.\n`);
      process.exit(1);
    }
    runs.push(readRun(dir));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const entries = fixedEntries(runs);
const transcript = {
  description:
    "Calls the core's tests made on the test providers with fixed inputs, with what each gave, " +
    'written by npm run vectors:native. A native provider must give the same. Bytes are base64.',
  entries,
};
const paths = transcriptUrls.map((url) => fileURLToPath(url));
for (const path of paths) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(transcript, null, 1)}\n`);
}
process.stdout.write(
  `Wrote ${entries.length} entries to ${paths.join(' and ')}:\n` +
    Object.entries(countByMethod(entries))
      .map(([method, count]) => `  ${method}: ${count}\n`)
      .join(''),
);
