// Reads and checks packages/crypto-native/android/boringssl.json, the BoringSSL release the Android
// native module builds from; shared by check-boringssl-pin.mjs and its tests. CMake reads the same
// file and refuses a download whose sha256 differs.
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';

export const pinUrl = new URL('../packages/crypto-native/android/boringssl.json', import.meta.url);

/** The only repository a pin may name a release of. */
export const REPOSITORY = 'google/boringssl';

const isPlainObject = (value) =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
/** BoringSSL's release tags: 0, the release date as YYYYMMDD, and a counter. */
const isVersion = (value) => typeof value === 'string' && /^0\.20\d{6}\.\d{1,3}$/.test(value);
const isSha256 = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

/** The name of the release's source tarball. */
export const assetName = (version) => `boringssl-${version}.tar.gz`;

/** The release tarball's download URL: the only URL a pin of `version` may give. */
export const releaseUrl = (version) =>
  `https://github.com/${REPOSITORY}/releases/download/${version}/${assetName(version)}`;

/** The pin at `url`, or a list of what is wrong with it. */
export function readPin(url = pinUrl) {
  let pin;
  try {
    pin = JSON.parse(readFileSync(url, 'utf8'));
  } catch (error) {
    return { pin: undefined, problems: [`boringssl.json is unreadable: ${error.message}`] };
  }
  if (!isPlainObject(pin)) return { pin, problems: ['boringssl.json is not an object'] };
  const problems = [];
  if (Object.keys(pin).sort().join() !== 'sha256,url,version') {
    problems.push('boringssl.json does not hold exactly version, url and sha256');
  }
  if (!isVersion(pin.version)) problems.push('version is not a BoringSSL release tag');
  else if (pin.url !== releaseUrl(pin.version)) {
    problems.push(`url is not ${releaseUrl(pin.version)}`);
  }
  if (!isSha256(pin.sha256)) problems.push('sha256 is not 64 lowercase hex characters');
  return { pin, problems };
}

/**
 * What is wrong with `release`, GitHub's API answer for the pin's tag, as the source of the pin:
 * it must be a published, final release whose tarball is the pinned URL with the pinned digest.
 */
export function releaseProblems(release, pin) {
  if (!isPlainObject(release)) return ['the release is not an object'];
  const problems = [];
  if (release.tag_name !== pin.version) problems.push(`the release is not ${pin.version}`);
  if (release.draft !== false || release.prerelease !== false) {
    problems.push('the release is a draft or a prerelease');
  }
  const assets = Array.isArray(release.assets) ? release.assets : [];
  const asset = assets.find((entry) => entry?.name === assetName(pin.version));
  if (!asset) {
    problems.push(`the release has no ${assetName(pin.version)}`);
  } else {
    if (asset.browser_download_url !== pin.url) problems.push('its download URL is not the pin');
    if (asset.digest !== `sha256:${pin.sha256}`) {
      problems.push(`GitHub gives its digest as ${asset.digest}, the pin as sha256:${pin.sha256}`);
    }
  }
  return problems;
}
