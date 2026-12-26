import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { Buffer } from 'node:buffer';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { checkSpec, compareUrl, isOnMain, sha256 } from './engine-spec-pin.mjs';

const COMMIT = '7ad0dddac83e52f92b203019face30a1f6dc1553';
const VECTOR = '{"cases":[]}\n';
const REQUIRED = [
  'Tests/CerebryteProtocolTests/Resources/rfc10073-mldsa65-ecdsa-p256-sha512.json',
  'spec/vectors/clock-offset.json',
  'spec/vectors/prekey.json',
  'spec/vectors/roster.json',
  'spec/vectors/sealed-box.json',
  'spec/vectors/session.json',
  'spec/vectors/signed-object.json',
  'spec/vectors/xwing.json',
];
const baseName = (source) => source.slice(source.lastIndexOf('/') + 1);

let path;
let dir;

function writePin(pin) {
  writeFileSync(join(path, 'PIN.json'), typeof pin === 'string' ? pin : JSON.stringify(pin));
}

function validPin() {
  return {
    repository: 'diamondgate/cerebryte',
    commit: COMMIT,
    files: Object.fromEntries(
      REQUIRED.map((source) => [baseName(source), { source, sha256: sha256(Buffer.from(VECTOR)) }]),
    ),
  };
}

function withEntry(name, entry) {
  const pin = validPin();
  pin.files[name] = entry;
  return pin;
}

const problems = () => checkSpec(dir).problems;

beforeEach(() => {
  path = mkdtempSync(join(tmpdir(), 'engine-spec-'));
  dir = pathToFileURL(`${path}/`);
  writePin(validPin());
  for (const source of REQUIRED) writeFileSync(join(path, baseName(source)), VECTOR);
  writeFileSync(join(path, 'README.md'), '# notes\n');
});

afterEach(() => {
  rmSync(path, { recursive: true, force: true });
});

describe('checkSpec', () => {
  it('accepts a directory that matches its pin', () => {
    expect(problems()).toEqual([]);
  });

  it('rejects a vendored file whose bytes changed', () => {
    writeFileSync(join(path, 'signed-object.json'), VECTOR.replace('[]', '[ ]'));
    expect(problems()).toEqual([expect.stringMatching(/^signed-object\.json has sha256 /)]);
  });

  it('rejects a listed file that is missing', () => {
    rmSync(join(path, 'signed-object.json'));
    expect(problems()).toEqual(['signed-object.json is listed in PIN.json but missing']);
  });

  it('rejects a listed file that is a directory or a symlink', () => {
    rmSync(join(path, 'signed-object.json'));
    mkdirSync(join(path, 'signed-object.json'));
    expect(problems()).toEqual(['signed-object.json is listed in PIN.json but missing']);

    rmSync(join(path, 'signed-object.json'), { recursive: true });
    writeFileSync(join(path, 'elsewhere'), VECTOR);
    symlinkSync(join(path, 'elsewhere'), join(path, 'signed-object.json'));
    expect(problems()).toContain('signed-object.json is listed in PIN.json but missing');
  });

  it('rejects a file that PIN.json does not list', () => {
    writeFileSync(join(path, 'grants.json'), VECTOR);
    expect(problems()).toEqual(['"grants.json" is in spec/engine but not listed in PIN.json']);
  });

  it('accepts a pinned file beyond the required ones', () => {
    const entry = { source: 'spec/vectors/grants.json', sha256: sha256(Buffer.from(VECTOR)) };
    writePin(withEntry('grants.json', entry));
    writeFileSync(join(path, 'grants.json'), VECTOR);
    expect(problems()).toEqual([]);
  });

  it('rejects an empty files object', () => {
    writePin({ ...validPin(), files: {} });
    expect(problems()).toEqual([
      'files is empty',
      ...REQUIRED.map((source) => `${source} is required but not pinned`),
    ]);
  });

  it.each(REQUIRED)('rejects a pin without %s', (source) => {
    const pin = validPin();
    delete pin.files[baseName(source)];
    writePin(pin);
    expect(problems()).toEqual([`${source} is required but not pinned`]);
  });

  it('rejects a required file pinned from another source', () => {
    const entry = {
      source: 'spec/vectors/rfc10073-mldsa65-ecdsa-p256-sha512.json',
      sha256: '0'.repeat(64),
    };
    writePin(withEntry('rfc10073-mldsa65-ecdsa-p256-sha512.json', entry));
    expect(problems()).toEqual([`${REQUIRED[0]} is required but not pinned`]);
  });

  it('rejects an unreadable or malformed PIN.json', () => {
    writePin('{"repository":');
    expect(problems()).toEqual([expect.stringMatching(/^PIN\.json is unreadable: /)]);
    rmSync(join(path, 'PIN.json'));
    expect(problems()).toEqual([expect.stringMatching(/^PIN\.json is unreadable: /)]);
    writePin('[]');
    expect(problems()).toEqual(['PIN.json is not an object']);
  });

  it.each([
    ['uppercase', COMMIT.toUpperCase()],
    ['short', COMMIT.slice(0, 7)],
    ['a branch', 'main'],
    ['missing', undefined],
  ])('rejects a commit that is %s', (_, commit) => {
    writePin({ ...validPin(), commit });
    expect(problems()).toEqual(['commit is not 40 lowercase hex characters']);
  });

  it.each(['someone/cerebryte', 'diamondgate/cerebryte-neuron', 'diamondgate/cerebryte/x'])(
    'rejects repository %s',
    (repository) => {
      writePin({ ...validPin(), repository });
      expect(problems()).toEqual(['repository is not diamondgate/cerebryte']);
    },
  );

  it.each([
    'Sources/CerebryteProtocol/signed-object.json',
    'spec/signed-object.json',
    'spec/vectors/nested/signed-object.json',
    'spec/vectors/../../signed-object.json',
    'spec/vectors/%2e%2e/signed-object.json',
    'spec/vectors/signed-object.js',
    '/spec/vectors/signed-object.json',
    'spec/vectors/.json',
    ['spec/vectors/signed-object.json'],
  ])('rejects source %j, which is off the allowlist', (source) => {
    writePin(withEntry('extra.json', { source, sha256: '0'.repeat(64) }));
    expect(problems()).toEqual([
      expect.stringMatching(/^"extra\.json": source is not a JSON file in /),
    ]);
  });

  it('rejects a name that is not the file name of its source', () => {
    const entry = { source: 'spec/vectors/session.json', sha256: '0'.repeat(64) };
    writePin(withEntry('renamed.json', entry));
    expect(problems()).toEqual(['"renamed.json" is not the file name of its source']);
  });

  it('rejects a source named like PIN.json or README.md', () => {
    const entry = { source: 'spec/vectors/pin.json', sha256: '0'.repeat(64) };
    writePin(withEntry('pin.json', entry));
    expect(problems()).toEqual(['"pin.json" is not the file name of its source']);
  });

  it.each(['0'.repeat(63), 'A'.repeat(64), undefined])('rejects sha256 %j', (hash) => {
    writePin(
      withEntry('signed-object.json', { source: 'spec/vectors/signed-object.json', sha256: hash }),
    );
    expect(problems()).toEqual(['"signed-object.json": sha256 is not 64 lowercase hex characters']);
  });

  it('rejects unknown keys and malformed entries', () => {
    writePin({ ...validPin(), branch: 'main' });
    expect(problems()).toEqual(['PIN.json has keys other than repository, commit and files']);

    const entry = { ...validPin().files['signed-object.json'], ref: 'main' };
    writePin(withEntry('signed-object.json', entry));
    expect(problems()).toEqual(['"signed-object.json" is not an object of source and sha256']);

    writePin({ ...validPin(), files: [] });
    expect(problems()).toEqual(['files is not an object']);
  });
});

describe('isOnMain', () => {
  const on = (status, sha = COMMIT) => isOnMain({ status, base_commit: { sha } }, COMMIT);

  it('accepts a commit main is ahead of or identical to', () => {
    expect(on('ahead')).toBe(true);
    expect(on('identical')).toBe(true);
  });

  it.each(['diverged', 'behind', undefined])('rejects status %j', (status) => {
    expect(on(status)).toBe(false);
  });

  it('rejects a comparison of another commit or of nothing', () => {
    expect(on('ahead', COMMIT.replace(/^7/, '8'))).toBe(false);
    expect(isOnMain({ status: 'ahead' }, COMMIT)).toBe(false);
    expect(isOnMain(null, COMMIT)).toBe(false);
    expect(isOnMain([], COMMIT)).toBe(false);
  });
});

describe('compareUrl', () => {
  it('compares the commit with main in the engine repository', () => {
    expect(compareUrl('diamondgate/cerebryte', COMMIT)).toBe(
      `https://api.github.com/repos/diamondgate/cerebryte/compare/${COMMIT}...main?per_page=1`,
    );
  });

  it('refuses a commit that would change the path', () => {
    expect(() => compareUrl('diamondgate/cerebryte', '../../other/repo')).toThrow(/^refusing /);
  });
});
