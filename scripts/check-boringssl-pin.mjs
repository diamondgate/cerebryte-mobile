// Checks packages/crypto-native/android/boringssl.json, the BoringSSL release the Android native
// module builds from. Offline, it checks the pin's form: a release tag, that release's tarball URL
// and a sha256. With --verify, it also asks GitHub's API that the tag is a published, final release
// of google/boringssl whose tarball has that URL and digest, and says which release is the latest,
// so a pin that has fallen behind shows. GITHUB_TOKEN, if set, authenticates those requests; read
// access is enough. The build itself downloads the tarball and refuses one with another sha256.
// Usage: node scripts/check-boringssl-pin.mjs [--verify]
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { readPin, releaseProblems, REPOSITORY } from './boringssl-pin.mjs';

const ATTEMPTS = 4;
const TIMEOUT_MS = 30_000;

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

const argument = process.argv[2];
if (argument !== undefined && argument !== '--verify') {
  fail('Usage: node scripts/check-boringssl-pin.mjs [--verify]');
}

const { pin, problems } = readPin();
if (problems.length > 0) {
  fail(`BoringSSL pin broken:\n${problems.map((problem) => `  ${problem}\n`).join('')}`);
}
if (argument !== '--verify') {
  process.stdout.write(`BoringSSL pin intact: ${REPOSITORY} ${pin.version}\n`);
  process.exit(0);
}

/** A GitHub API answer as JSON, retrying network errors, timeouts, 429 and 5xx with backoff. */
async function api(path) {
  const token = process.env.GITHUB_TOKEN;
  const url = `https://api.github.com/repos/${REPOSITORY}/${path}`;
  for (let attempt = 1; ; attempt++) {
    let reason;
    try {
      const response = await globalThis.fetch(url, {
        headers: {
          accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        redirect: 'error',
        signal: globalThis.AbortSignal.timeout(TIMEOUT_MS),
      });
      if (response.ok) return await response.json();
      if (response.status < 500 && response.status !== 429) {
        fail(`GET ${url} failed: HTTP ${response.status}`);
      }
      reason = `HTTP ${response.status}`;
    } catch (error) {
      reason = error?.cause?.message ?? error?.message ?? String(error);
    }
    if (attempt === ATTEMPTS) fail(`GET ${url} failed after ${ATTEMPTS} attempts: ${reason}`);
    process.stderr.write(`GET ${url}: ${reason}; retrying\n`);
    await sleep(1000 * 2 ** attempt);
  }
}

const release = await api(`releases/tags/${encodeURIComponent(pin.version)}`);
const mismatches = releaseProblems(release, pin);
if (mismatches.length > 0) {
  fail(
    `BoringSSL pin does not match ${REPOSITORY} ${pin.version}:\n` +
      mismatches.map((problem) => `  ${problem}\n`).join(''),
  );
}
const latest = (await api('releases/latest'))?.tag_name;
process.stdout.write(
  `BoringSSL pin matches ${REPOSITORY} ${pin.version}` +
    (latest === pin.version ? ', the latest release\n' : `; the latest release is ${latest}\n`),
);
