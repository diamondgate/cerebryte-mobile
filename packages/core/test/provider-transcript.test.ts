import { describe, expect, it } from 'vitest';
import { toBase64 } from '../src/bytes';
import { recordCalls } from './provider-transcript';
import type { TranscriptEntry } from './provider-transcript';

const of = (...values: number[]) => Uint8Array.from(values);
const b64 = (...values: number[]) => toBase64(of(...values));

/** A provider with fixed answers, whose contexts open only a ciphertext starting with 9. */
function fakeProvider() {
  class Context {
    #released = false;
    async open(_additionalData: Uint8Array, ciphertext: Uint8Array) {
      if (this.#released) throw new TypeError('released');
      return ciphertext[0] === 9 ? of(7) : null;
    }
    async release() {
      this.#released = true;
    }
  }
  const bytes = async (..._args: Uint8Array[]) => of(2, 5);
  return {
    verify: async (..._args: Uint8Array[]) => true,
    checkPublicKey: async (_publicKey: Uint8Array) => false,
    checkEncapsulationKey: async (_publicKey: Uint8Array) => true,
    sha256: bytes,
    sha512: bytes,
    aesGcmOpen: async (..._args: Uint8Array[]): Promise<Uint8Array> => {
      throw new RangeError('tag');
    },
    decapsulationKeyFromSeed: async (seed: Uint8Array) => {
      if (seed.length !== 1) throw new RangeError('seed');
      return { privateKey: {}, publicKey: of(4, 4) };
    },
    generateDecapsulationKey: async () => ({ privateKey: {}, publicKey: of(4) }),
    releaseDecapsulationKey: async (_key: object) => undefined,
    decapsulate: async (_key: object, _encapsulation: Uint8Array) => of(3),
    setupRecipient: async (_key: object, encapsulation: Uint8Array, _info: Uint8Array) => {
      if (encapsulation.length === 0) throw new RangeError('encapsulation');
      return new Context();
    },
  };
}

function recorded() {
  const provider = fakeProvider();
  const sink: TranscriptEntry[] = [];
  recordCalls(provider, sink);
  return { provider, sink };
}

/** Calls a method the way untyped code could. */
const loosely = (method: (...args: never[]) => Promise<unknown>, ...args: unknown[]) =>
  (method as (...args: unknown[]) => Promise<unknown>)(...args);

describe('recordCalls', () => {
  it('records the checks, hashes and AES-GCM opens with what each gave, passing it on', async () => {
    const { provider, sink } = recorded();
    expect(await provider.verify(of(1), of(2), of(3), of(4))).toBe(true);
    expect(await provider.checkPublicKey(of(5))).toBe(false);
    expect(await provider.checkEncapsulationKey(of(6))).toBe(true);
    expect(await provider.sha256(of(7))).toEqual(of(2, 5));
    expect(await provider.sha512(of(8))).toEqual(of(2, 5));
    await expect(provider.aesGcmOpen(of(1), of(2), of(3), of(4))).rejects.toThrow('tag');
    expect(sink).toEqual([
      {
        method: 'verify',
        publicKey: b64(1),
        signature: b64(2),
        message: b64(3),
        context: b64(4),
        result: true,
      },
      { method: 'checkPublicKey', publicKey: b64(5), result: false },
      { method: 'checkEncapsulationKey', publicKey: b64(6), result: true },
      { method: 'sha256', data: b64(7), result: b64(2, 5) },
      { method: 'sha512', data: b64(8), result: b64(2, 5) },
      {
        method: 'aesGcmOpen',
        key: b64(1),
        nonce: b64(2),
        ciphertext: b64(3),
        additionalData: b64(4),
        rejects: true,
      },
    ]);
  });

  it('records nothing for a call with an argument that is not a Uint8Array', async () => {
    const { provider, sink } = recorded();
    expect(await loosely(provider.verify, of(1), [2], of(3), of(4))).toBe(true);
    expect(await loosely(provider.checkPublicKey)).toBe(false);
    expect(await loosely(provider.sha256, 'abc')).toEqual(of(2, 5));
    expect(sink).toEqual([]);
  });

  it('records a key from a seed, and decapsulation with it until it is released', async () => {
    const { provider, sink } = recorded();
    const { privateKey } = await provider.decapsulationKeyFromSeed(of(1));
    await expect(provider.decapsulationKeyFromSeed(of(1, 2))).rejects.toThrow('seed');
    expect(await provider.decapsulate(privateKey, of(8))).toEqual(of(3));
    await provider.releaseDecapsulationKey(privateKey);
    await provider.decapsulate(privateKey, of(9));
    const generated = await provider.generateDecapsulationKey();
    await provider.decapsulate(generated.privateKey, of(9));
    expect(sink).toEqual([
      { method: 'decapsulationKeyFromSeed', seed: b64(1), result: b64(4, 4) },
      { method: 'decapsulationKeyFromSeed', seed: b64(1, 2), rejects: true },
      { method: 'decapsulate', seed: b64(1), encapsulation: b64(8), result: b64(3) },
    ]);
  });

  it('records a recipient set up with a key from a seed, then its opens and release in order', async () => {
    const { provider, sink } = recorded();
    const { privateKey } = await provider.decapsulationKeyFromSeed(of(1));
    await expect(provider.setupRecipient(privateKey, of(), of(5))).rejects.toThrow();
    const context = await provider.setupRecipient(privateKey, of(2), of(5));
    // Not awaited one by one: each step takes its place when the call is made.
    const opens = [context.open(of(0), of(1)), context.open(of(0), of(9, 9))];
    expect(await Promise.all(opens)).toEqual([null, of(7)]);
    expect(await loosely(context.open, 'aad', of(9))).toEqual(of(7));
    await context.release();
    await expect(context.open(of(0), of(9))).rejects.toThrow('released');
    const generated = await provider.generateDecapsulationKey();
    await provider.setupRecipient(generated.privateKey, of(2), of(5));
    expect(sink.slice(1)).toEqual([
      { method: 'setupRecipient', seed: b64(1), encapsulation: b64(), info: b64(5), rejects: true },
      {
        method: 'setupRecipient',
        seed: b64(1),
        encapsulation: b64(2),
        info: b64(5),
        steps: [
          { open: { additionalData: b64(0), ciphertext: b64(1) }, result: null },
          { open: { additionalData: b64(0), ciphertext: b64(9, 9) }, result: b64(7) },
          { release: true },
          { open: { additionalData: b64(0), ciphertext: b64(9) }, rejects: true },
        ],
      },
    ]);
  });
});
