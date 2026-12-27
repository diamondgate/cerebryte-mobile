import process from 'node:process';
import { defineConfig } from 'vitest/config';
import { RECORD_DIR_VARIABLE } from './scripts/provider-transcript.mjs';

export default defineConfig({
  test: {
    // Records the provider transcript for `npm run vectors:native`, and only then.
    setupFiles: process.env[RECORD_DIR_VARIABLE] ? ['./scripts/provider-transcript.setup.mjs'] : [],
  },
});
