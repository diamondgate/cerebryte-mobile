import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { readPin, releaseProblems, releaseUrl } from './boringssl-pin.mjs';

const VERSION = '0.20261208.0';
const SHA256 = '422f8e945310dfb2100521335623739108501440eb2ebdefc0bb68f060a695f6';
const URL_OF_VERSION =
  'https://github.com/google/boringssl/releases/download/0.20261208.0/boringssl-0.20261208.0.tar.gz';

let path;

const validPin = () => ({ version: VERSION, url: URL_OF_VERSION, sha256: SHA256 });

function problemsOf(pin) {
  writeFileSync(join(path, 'boringssl.json'), typeof pin === 'string' ? pin : JSON.stringify(pin));
  return readPin(pathToFileURL(join(path, 'boringssl.json'))).problems;
}

beforeEach(() => {
  path = mkdtempSync(join(tmpdir(), 'boringssl-pin-'));
});

afterEach(() => {
  rmSync(path, { recursive: true, force: true });
});

describe('readPin', () => {
  it('accepts the repository pin', () => {
    expect(readPin().problems).toEqual([]);
  });

  it('accepts a release tag, its tarball URL and a sha256', () => {
    expect(releaseUrl(VERSION)).toBe(URL_OF_VERSION);
    expect(problemsOf(validPin())).toEqual([]);
  });

  it('refuses a file that is not a JSON object', () => {
    expect(problemsOf('{')[0]).toMatch(/^boringssl\.json is unreadable/);
    expect(problemsOf('[]')).toEqual(['boringssl.json is not an object']);
  });

  it('refuses a missing or an extra key', () => {
    expect(problemsOf({ version: VERSION, url: URL_OF_VERSION })).toContain(
      'boringssl.json does not hold exactly version, url and sha256',
    );
    expect(problemsOf({ ...validPin(), branch: 'main' })).toContain(
      'boringssl.json does not hold exactly version, url and sha256',
    );
  });

  it('refuses a version that is not a release tag', () => {
    for (const version of ['main', '0.20261208', '1.20261208.0', '0.2026120.0', ' 0.20261208.0']) {
      expect(problemsOf({ ...validPin(), version })).toContain(
        'version is not a BoringSSL release tag',
      );
    }
  });

  it('refuses any URL but the release tarball of the version', () => {
    const urls = [
      URL_OF_VERSION.replace('google/boringssl', 'example/boringssl'),
      URL_OF_VERSION.replace('0.20261208.0.tar.gz', '0.20261105.0.tar.gz'),
      'https://api.github.com/repos/google/boringssl/tarball/0.20261208.0',
      URL_OF_VERSION.replace('https:', 'http:'),
    ];
    for (const url of urls) {
      expect(problemsOf({ ...validPin(), url })).toEqual([`url is not ${URL_OF_VERSION}`]);
    }
  });

  it('refuses a sha256 that is not 64 lowercase hex characters', () => {
    for (const sha256 of [SHA256.toUpperCase(), SHA256.slice(1), `sha256:${SHA256}`, 0]) {
      expect(problemsOf({ ...validPin(), sha256 })).toEqual([
        'sha256 is not 64 lowercase hex characters',
      ]);
    }
  });
});

describe('releaseProblems', () => {
  const asset = () => ({
    name: `boringssl-${VERSION}.tar.gz`,
    browser_download_url: URL_OF_VERSION,
    digest: `sha256:${SHA256}`,
  });
  const release = (overrides = {}) => ({
    tag_name: VERSION,
    draft: false,
    prerelease: false,
    assets: [asset()],
    ...overrides,
  });

  it('accepts the final release whose tarball has the pinned URL and digest', () => {
    expect(releaseProblems(release(), validPin())).toEqual([]);
  });

  it('refuses another tag, a draft and a prerelease', () => {
    expect(releaseProblems(release({ tag_name: '0.20261105.0' }), validPin())).toEqual([
      `the release is not ${VERSION}`,
    ]);
    for (const overrides of [{ draft: true }, { prerelease: true }, { prerelease: undefined }]) {
      expect(releaseProblems(release(overrides), validPin())).toEqual([
        'the release is a draft or a prerelease',
      ]);
    }
  });

  it('refuses a release without the tarball, or whose tarball differs from the pin', () => {
    expect(releaseProblems(release({ assets: [] }), validPin())).toEqual([
      `the release has no boringssl-${VERSION}.tar.gz`,
    ]);
    const moved = { ...asset(), browser_download_url: `${URL_OF_VERSION}?x` };
    expect(releaseProblems(release({ assets: [moved] }), validPin())).toEqual([
      'its download URL is not the pin',
    ]);
    const other = { ...asset(), digest: `sha256:${'0'.repeat(64)}` };
    expect(releaseProblems(release({ assets: [other] }), validPin())).toEqual([
      `GitHub gives its digest as sha256:${'0'.repeat(64)}, the pin as sha256:${SHA256}`,
    ]);
  });

  it('refuses an answer that is not a release', () => {
    expect(releaseProblems(null, validPin())).toEqual(['the release is not an object']);
  });
});
