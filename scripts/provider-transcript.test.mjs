import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { countByMethod, fixedEntries, readRun } from './provider-transcript.mjs';

const verify = (signature, result) => ({ method: 'verify', signature, result });
const sha256 = (data) => ({ method: 'sha256', data, result: 'AA==' });

describe('fixedEntries', () => {
  it('keeps the calls every run made alike, each once, in a stable order', () => {
    const first = [sha256('AQ=='), verify('Ag==', true), verify('Ag==', true), sha256('Aw==')];
    const second = [verify('Ag==', true), sha256('BA=='), sha256('AQ==')];
    expect(fixedEntries([first, second])).toEqual([sha256('AQ=='), verify('Ag==', true)]);
    expect(fixedEntries([second, first])).toEqual(fixedEntries([first, second]));
  });

  it('drops a call whose answer differs between runs', () => {
    expect(fixedEntries([[verify('Ag==', true)], [verify('Ag==', false)]])).toEqual([]);
  });

  it('needs at least two runs', () => {
    expect(() => fixedEntries([[sha256('AQ==')]])).toThrow(RangeError);
  });
});

describe('readRun', () => {
  let dir;
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  it("joins every test file's calls", () => {
    dir = mkdtempSync(join(tmpdir(), 'provider-transcript-test-'));
    writeFileSync(join(dir, 'a.json'), JSON.stringify([sha256('AQ==')]));
    writeFileSync(join(dir, 'b.json'), JSON.stringify([verify('Ag==', false)]));
    writeFileSync(join(dir, 'notes.txt'), 'not a run');
    expect(readRun(dir)).toHaveLength(2);
  });
});

describe('countByMethod', () => {
  it('counts the entries of each method, in method order', () => {
    expect(countByMethod([verify('Ag==', true), sha256('AQ=='), verify('Aw==', false)])).toEqual({
      sha256: 1,
      verify: 2,
    });
    expect(Object.keys(countByMethod([verify('Ag==', true), sha256('AQ==')]))).toEqual([
      'sha256',
      'verify',
    ]);
  });
});
