// Reads and checks spec/engine; shared by check-engine-spec.mjs and sync-engine-spec.mjs.
import { createHash } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { URL } from 'node:url';

export const specDir = new URL('../spec/engine/', import.meta.url);

// The only repository and engine directories a pin may vendor from.
const REPOSITORY = 'diamondgate/cerebryte';
const SOURCE_DIRS = ['spec/vectors/', 'Tests/CerebryteProtocolTests/Resources/'];
// The vectors the core is tested against; a pin may add others but never drop one of these.
const REQUIRED_SOURCES = [
  'Tests/CerebryteProtocolTests/Resources/rfc10073-mldsa65-ecdsa-p256-sha512.json',
  'spec/vectors/clock-offset.json',
  'spec/vectors/prekey.json',
  'spec/vectors/roster.json',
  'spec/vectors/sealed-box.json',
  'spec/vectors/session.json',
  'spec/vectors/signed-object.json',
  'spec/vectors/xwing.json',
];

const ownFiles = new Set(['pin.json', 'readme.md']);
const isOwnFile = (name) => ownFiles.has(name.toLowerCase());
export const isCommit = (value) => typeof value === 'string' && /^[0-9a-f]{40}$/.test(value);

const isPlainObject = (value) =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const hasOnlyKeys = (value, keys) => Object.keys(value).every((key) => keys.includes(key));
const isSha256 = (value) => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
// A JSON file directly inside an allowed directory; the name alphabet excludes '/', '%', '\', '?'
// and '#', and a leading '.' rules out '.' and '..'.
const isSource = (value) =>
  typeof value === 'string' &&
  SOURCE_DIRS.some(
    (dir) => value.startsWith(dir) && /^\w[\w.-]*\.json$/.test(value.slice(dir.length)),
  );
const baseName = (source) => source.slice(source.lastIndexOf('/') + 1);

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

/** PIN.json in `dir`, or a list of what is wrong with it. */
export function readPin(dir = specDir) {
  let pin;
  try {
    pin = JSON.parse(readFileSync(new URL('PIN.json', dir), 'utf8'));
  } catch (error) {
    return { pin: undefined, problems: [`PIN.json is unreadable: ${error.message}`] };
  }
  if (!isPlainObject(pin)) return { pin, problems: ['PIN.json is not an object'] };
  const problems = [];
  if (!hasOnlyKeys(pin, ['repository', 'commit', 'files']))
    problems.push('PIN.json has keys other than repository, commit and files');
  if (pin.repository !== REPOSITORY) problems.push(`repository is not ${REPOSITORY}`);
  if (!isCommit(pin.commit)) problems.push('commit is not 40 lowercase hex characters');
  if (!isPlainObject(pin.files)) {
    problems.push('files is not an object');
    return { pin, problems };
  }
  for (const [name, entry] of Object.entries(pin.files)) {
    const label = JSON.stringify(name);
    if (!isPlainObject(entry) || !hasOnlyKeys(entry, ['source', 'sha256'])) {
      problems.push(`${label} is not an object of source and sha256`);
      continue;
    }
    if (!isSource(entry.source)) {
      problems.push(`${label}: source is not a JSON file in ${SOURCE_DIRS.join(' or ')}`);
    } else if (name !== baseName(entry.source) || isOwnFile(name)) {
      problems.push(`${label} is not the file name of its source`);
    }
    if (!isSha256(entry.sha256))
      problems.push(`${label}: sha256 is not 64 lowercase hex characters`);
  }
  if (Object.keys(pin.files).length === 0) problems.push('files is empty');
  for (const source of REQUIRED_SOURCES) {
    if (pin.files[baseName(source)]?.source !== source)
      problems.push(`${source} is required but not pinned`);
  }
  return { pin, problems };
}

/** Problems with `dir`: PIN.json itself, then any listed file missing or changed, or any extra. */
export function checkSpec(dir = specDir) {
  const { pin, problems } = readPin(dir);
  if (problems.length > 0) return { pin, problems };
  for (const [name, entry] of Object.entries(pin.files)) {
    const url = new URL(name, dir);
    let bytes;
    try {
      if (!lstatSync(url).isFile()) throw new Error('not a regular file');
      bytes = readFileSync(url);
    } catch {
      problems.push(`${name} is listed in PIN.json but missing`);
      continue;
    }
    const actual = sha256(bytes);
    if (actual !== entry.sha256) {
      problems.push(`${name} has sha256 ${actual}, PIN.json expects ${entry.sha256}`);
    }
  }
  for (const name of readdirSync(dir)) {
    if (name !== 'PIN.json' && name !== 'README.md' && !Object.hasOwn(pin.files, name)) {
      problems.push(`${JSON.stringify(name)} is in spec/engine but not listed in PIN.json`);
    }
  }
  return { pin, problems };
}

/** The GitHub API URL that compares `commit` with the engine's main branch. */
export function compareUrl(repository, commit) {
  const url = `https://api.github.com/repos/${repository}/compare/${commit}...main?per_page=1`;
  if (new URL(url).pathname !== `/repos/${repository}/compare/${commit}...main`) {
    throw new Error(`refusing ${url}: it leaves ${repository}`);
  }
  return url;
}

/**
 * Whether a compare response for `commit` (from `compareUrl`) shows it on main. GitHub serves a
 * fork's commits under the upstream's URLs, so a download alone does not show that.
 */
export function isOnMain(comparison, commit) {
  return (
    isPlainObject(comparison) &&
    comparison.base_commit?.sha === commit &&
    (comparison.status === 'ahead' || comparison.status === 'identical')
  );
}

/** The raw.githubusercontent.com URL of `source` at `commit`, refusing anything outside that tree. */
export function rawUrl(repository, commit, source) {
  const url = `https://raw.githubusercontent.com/${repository}/${commit}/${source}`;
  if (!new URL(url).pathname.startsWith(`/${repository}/${commit}/`)) {
    throw new Error(`refusing ${url}: it leaves ${repository} at ${commit}`);
  }
  return url;
}
