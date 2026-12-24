// Offline check that spec/engine holds exactly the files PIN.json lists, byte for byte.
// Usage: node scripts/check-engine-spec.mjs
import process from 'node:process';
import { checkSpec } from './engine-spec-pin.mjs';

const { pin, problems } = checkSpec();

if (problems.length > 0) {
  process.stderr.write(
    'Engine spec pin broken (spec/engine must match the engine repo at the pinned commit):\n' +
      problems.map((problem) => `  ${problem}\n`).join('') +
      'Update it with: node scripts/sync-engine-spec.mjs <commit>\n',
  );
  process.exit(1);
}

process.stdout.write(
  `Engine spec pin intact: ${Object.keys(pin.files).length} file(s) at ${pin.repository}@${pin.commit}\n`,
);
