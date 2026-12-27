// Vitest setup that records the provider transcript; vitest.config.mjs loads it only when
// CEREBRYTE_PROVIDER_TRANSCRIPT_DIR is set. It runs before each test file, patches the test
// providers that file imports, and writes the file's calls to the directory once it is done.
import { randomUUID } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import process from 'node:process';
import { afterAll } from 'vitest';
import { nodeProvider } from '../packages/core/test/node-provider.ts';
import { recordCalls } from '../packages/core/test/provider-transcript.ts';
import { vectorProvider } from '../packages/core/test/vector-provider.ts';
import { RECORD_DIR_VARIABLE } from './provider-transcript.mjs';

const dir = process.env[RECORD_DIR_VARIABLE];
if (!dir) throw new Error(`${RECORD_DIR_VARIABLE} is not set`);

const entries = [];
// vectorProvider holds its own references to nodeProvider's methods, so each is patched.
recordCalls(nodeProvider, entries);
recordCalls(vectorProvider, entries);

afterAll(() => {
  writeFileSync(join(dir, `${randomUUID()}.json`), JSON.stringify(entries));
});
