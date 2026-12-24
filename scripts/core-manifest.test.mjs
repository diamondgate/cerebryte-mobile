import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import { describe, expect, it } from 'vitest';

// packages/core runs on every platform and under test, so it ships no runtime packages.
const ALLOWED = [];

const manifest = JSON.parse(
  readFileSync(new URL('../packages/core/package.json', import.meta.url), 'utf8'),
);

describe('packages/core/package.json', () => {
  it.each(['dependencies', 'peerDependencies', 'optionalDependencies'])(
    'has no %s beyond the allowlist',
    (field) => {
      const extra = Object.keys(manifest[field] ?? {}).filter((name) => !ALLOWED.includes(name));
      expect(extra).toEqual([]);
    },
  );
});
