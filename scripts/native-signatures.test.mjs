// Checks signatures a native provider made with the core's own verifier, the test provider over
// Node's WebCrypto: the Android instrumentation tests write them (SignaturesForTheCoreTest), and
// Gradle copies them off the device. Runs only where CEREBRYTE_NATIVE_SIGNATURES names the
// directory Gradle copied them to, and then fails unless it holds some:
//   CEREBRYTE_NATIVE_SIGNATURES=<dir> npx vitest run scripts/native-signatures.test.mjs
import { Buffer } from 'node:buffer';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import process from 'node:process';
import { describe, expect, it } from 'vitest';
import { nodeProvider } from '../packages/core/test/node-provider.ts';

const FILE = 'native-signatures.json';
/** What SignaturesForTheCoreTest signs: three contexts, two messages each. */
const SIGNATURE_FLOOR = 6;
const dir = process.env.CEREBRYTE_NATIVE_SIGNATURES;
const bytes = (base64) => new Uint8Array(Buffer.from(base64, 'base64'));
const flipped = (data, index) => {
  const copy = data.slice();
  copy[index] ^= 1;
  return copy;
};

describe.runIf(dir)('signatures a native provider made', () => {
  const files = dir
    ? readdirSync(dir, { recursive: true })
        .filter((name) => name === FILE || name.endsWith(`/${FILE}`))
        .map((name) => JSON.parse(readFileSync(join(dir, name), 'utf8')))
    : [];

  it('are there', () => {
    expect(files.length).toBeGreaterThan(0);
    for (const file of files)
      expect(file.signatures.length).toBeGreaterThanOrEqual(SIGNATURE_FLOOR);
  });

  it('verify with the core’s verifier, and fail once changed', async () => {
    for (const file of files) {
      const publicKey = bytes(file.publicKey);
      await expect(nodeProvider.checkPublicKey(publicKey)).resolves.toBe(true);
      for (const entry of file.signatures) {
        const [message, context, signature] = [entry.message, entry.context, entry.signature].map(
          bytes,
        );
        await expect(nodeProvider.verify(publicKey, signature, message, context)).resolves.toBe(
          true,
        );
        const otherContext = Uint8Array.of(...context.subarray(0, 254), 0x01);
        for (const [name, args] of [
          ['another context', [publicKey, signature, message, otherContext]],
          ['another message', [publicKey, signature, Uint8Array.of(...message, 0), context]],
          ['a flipped ML-DSA-65 byte', [publicKey, flipped(signature, 0), message, context]],
          [
            'a flipped ECDSA byte',
            [publicKey, flipped(signature, signature.length - 1), message, context],
          ],
        ]) {
          await expect(nodeProvider.verify(...args), name).resolves.toBe(false);
        }
      }
    }
  });
});
