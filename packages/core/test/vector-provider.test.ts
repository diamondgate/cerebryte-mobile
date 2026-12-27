import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { describe, expect, it } from 'vitest';
import sealedBoxVectors from '../../../spec/engine/sealed-box.json' with { type: 'json' };
import xwing from '../../../spec/engine/xwing.json' with { type: 'json' };
import { concatBytes, fromHex } from '../src/bytes';
import { ENCAPSULATION_LENGTH, PUBLIC_KEY_LENGTH } from './hpke';
import { bytes } from './signed-object.fixtures';
import { vectorProvider as provider } from './vector-provider';

const text = (value: string) => Uint8Array.from(value, (c) => c.charCodeAt(0));
const INFO = text('cerebryte/test/info');
const AAD = text('header');

/** `value` as 32 little-endian bytes: an X25519 u-coordinate. */
function littleEndian(value: bigint): Uint8Array {
  return Uint8Array.from({ length: 32 }, (_, index) =>
    Number((value >> BigInt(8 * index)) & 0xffn),
  );
}

const P = 2n ** 255n - 19n;
/** u-coordinates whose X25519 with any clamped scalar is all zero. */
const SMALL_ORDER: Record<string, Uint8Array> = {
  'u = 0': littleEndian(0n),
  'u = 1': littleEndian(1n),
  'u = p - 1': littleEndian(P - 1n),
  'u = p': littleEndian(P),
  'u = p + 1': littleEndian(P + 1n),
  'order 8, first': fromHex('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800'),
  'order 8, second': fromHex('5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157'),
  // RFC 7748 masks bit 255 before it reads u, so these are u = 1 and u = p + 1.
  'u = 1 with bit 255 set': littleEndian(1n + 2n ** 255n),
  'u = p + 1 with bit 255 set': littleEndian(P + 1n + 2n ** 255n),
};

/**
 * u-coordinates X25519 reads as another u, of large order: RFC 7748 masks bit 255 and reduces u
 * modulo p. X-Wing hashes the X25519 bytes as given, so the platforms must agree on these too.
 */
const NONCANONICAL: Record<string, (u: Uint8Array) => Uint8Array> = {
  "the vector's u with bit 255 set": (u) => {
    const set = new Uint8Array(u);
    set[31] = (set[31] ?? 0) | 0x80;
    return set;
  },
  'u = p + 9, read as 9': () => littleEndian(P + 9n),
  'u = 2^255 - 1, read as 18': () => littleEndian(2n ** 255n - 1n),
};

/** `publicKey` with ML-KEM coefficient `index` (0 to 767) set to `value`. */
function withCoefficient(publicKey: Uint8Array, index: number, value: number): Uint8Array {
  const key = new Uint8Array(publicKey);
  const offset = 3 * (index >> 1);
  const at = (i: number) => key[offset + i] ?? 0;
  if (index % 2 === 0) {
    key[offset] = value & 0xff;
    key[offset + 1] = (at(1) & 0xf0) | (value >> 8);
  } else {
    key[offset + 1] = (at(1) & 0x0f) | ((value & 0x0f) << 4);
    key[offset + 2] = value >> 4;
  }
  return key;
}

const withX25519 = (data: Uint8Array, u: Uint8Array) =>
  concatBytes(data.subarray(0, data.length - 32), u);

async function outcome(promise: Promise<unknown>): Promise<'resolved' | 'rejected'> {
  try {
    await promise;
    return 'resolved';
  } catch {
    return 'rejected';
  }
}

/** The first xwing.json case: fixed inputs, so the checks on them reach the provider transcript. */
const [VECTOR] = xwing.cases;
if (!VECTOR) throw new Error('xwing.json has no cases');
const VECTOR_KEY = bytes(VECTOR.public_key);
const VECTOR_SEED = bytes(VECTOR.seed);
const VECTOR_ENCAPSULATION = bytes(VECTOR.ciphertext);

/** The vector's key, from its seed, and the vector's ciphertext to it. */
async function seeded() {
  const { privateKey } = await provider.decapsulationKeyFromSeed(VECTOR_SEED);
  return { privateKey, encapsulation: VECTOR_ENCAPSULATION };
}

async function pair() {
  const recipient = await provider.generateDecapsulationKey();
  const sender = await provider.setupSender(recipient.publicKey, INFO);
  const context = await provider.setupRecipient(recipient.privateKey, sender.encapsulation, INFO);
  return { recipient, sender, context };
}

describe('X-Wing in the vector provider, with xwing.json', () => {
  const ran = new Set<string>();

  it.each(xwing.cases.map((c) => [c.name, c] as const))('%s', async (name, vector) => {
    const { privateKey, publicKey } = await provider.decapsulationKeyFromSeed(bytes(vector.seed));
    expect(publicKey).toStrictEqual(bytes(vector.public_key));
    const secret = await provider.decapsulate(privateKey, bytes(vector.ciphertext));
    expect(secret).toStrictEqual(bytes(vector.ss));
    ran.add(name);
  });

  it('ran every case', () => {
    expect(xwing.cases).toHaveLength(7);
    expect(ran).toStrictEqual(new Set(xwing.cases.map((c) => c.name)));
  });

  // The provider's setupSender takes noble's encapsulation, whose randomness only noble can fix.
  it("encapsulates as the draft's vectors do, with their randomness", () => {
    const drafts = xwing.cases.flatMap((c) =>
      c.encapsulation_seed === undefined ? [] : [{ ...c, randomness: c.encapsulation_seed }],
    );
    expect(drafts.map((c) => c.name)).toStrictEqual(['draft-1', 'draft-2', 'draft-3']);
    for (const vector of drafts) {
      const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(
        bytes(vector.public_key),
        bytes(vector.randomness),
      );
      expect(new Uint8Array(cipherText)).toStrictEqual(bytes(vector.ciphertext));
      expect(new Uint8Array(sharedSecret)).toStrictEqual(bytes(vector.ss));
    }
  });

  it('refuses a seed that is not 32 bytes', async () => {
    for (const length of [0, 31, 33, 64]) {
      await expect(provider.decapsulationKeyFromSeed(new Uint8Array(length))).rejects.toThrow(
        RangeError,
      );
    }
  });
});

describe('checkEncapsulationKey', () => {
  it('accepts generated keys and every vector key', async () => {
    const generated = await provider.generateDecapsulationKey();
    expect(generated.publicKey).toHaveLength(PUBLIC_KEY_LENGTH);
    expect(await provider.checkEncapsulationKey(generated.publicKey)).toBe(true);
    for (const vector of xwing.cases) {
      expect(await provider.checkEncapsulationKey(bytes(vector.public_key))).toBe(true);
    }
  });

  it('refuses a key of the wrong length or type', async () => {
    const publicKey = VECTOR_KEY;
    for (const key of [
      publicKey.subarray(1),
      concatBytes(publicKey, Uint8Array.of(0)),
      new Uint8Array(0),
    ]) {
      expect(await provider.checkEncapsulationKey(key)).toBe(false);
    }
    const notBytes = Array.from(publicKey) as unknown as Uint8Array;
    expect(await provider.checkEncapsulationKey(notBytes)).toBe(false);
  });

  it('refuses an ML-KEM coefficient of q, and takes q - 1', async () => {
    const publicKey = VECTOR_KEY;
    for (const index of [0, 1, 766, 767]) {
      expect(await provider.checkEncapsulationKey(withCoefficient(publicKey, index, 3329))).toBe(
        false,
      );
      expect(await provider.checkEncapsulationKey(withCoefficient(publicKey, index, 4095))).toBe(
        false,
      );
      expect(await provider.checkEncapsulationKey(withCoefficient(publicKey, index, 3328))).toBe(
        true,
      );
    }
  });

  it('refuses 1216 zero bytes', async () => {
    expect(await provider.checkEncapsulationKey(new Uint8Array(PUBLIC_KEY_LENGTH))).toBe(false);
  });

  it.each(Object.entries(SMALL_ORDER))('refuses an X25519 key at %s', async (_, u) => {
    const key = withX25519(VECTOR_KEY, u);
    expect(await provider.checkEncapsulationKey(key)).toBe(false);
    await expect(provider.setupSender(key, INFO)).rejects.toThrow();
  });

  it.each(Object.entries(NONCANONICAL))('takes an X25519 key at %s', async (_, nonCanonical) => {
    const key = withX25519(VECTOR_KEY, nonCanonical(VECTOR_KEY.subarray(-32)));
    expect(await provider.checkEncapsulationKey(key)).toBe(true);
    const { encapsulation } = await provider.setupSender(key, INFO);
    expect(encapsulation).toHaveLength(ENCAPSULATION_LENGTH);
  });

  it('is what setupSender requires', async () => {
    await expect(
      provider.setupSender(withCoefficient(VECTOR_KEY, 0, 3329), INFO),
    ).rejects.toThrow();
    await expect(provider.setupSender(VECTOR_KEY.subarray(1), INFO)).rejects.toThrow();
  });
});

describe('HPKE base mode in the vector provider', () => {
  // Read at fixed offsets, apart from the core's parser: one recipient "node-00", then the content.
  it('opens the content key and content the engine sealed in the vector box "single"', async () => {
    const { opener } = sealedBoxVectors;
    const box = bytes(sealedBoxVectors.objects.single);
    const prekey = opener.prekeys.find((entry) => entry.node === 'node-00');
    if (!prekey) throw new Error('no prekey for node-00');
    const { privateKey } = await provider.decapsulationKeyFromSeed(bytes(prekey.seed));
    const binding = fromHex(opener.binding_encoding);
    const wrapContext = concatBytes(binding, box.subarray(5, 29));
    const encapsulation = box.subarray(33, 33 + ENCAPSULATION_LENGTH);
    const wrappedKey = box.subarray(1157, 1205);
    const context = await provider.setupRecipient(privateKey, encapsulation, wrapContext);
    const contentKey = await context.open(wrapContext, wrappedKey);
    expect(contentKey).toHaveLength(32);

    const header = box.subarray(0, 1205);
    const content = box.subarray(1209);
    const plaintext = await provider.aesGcmOpen(
      contentKey ?? new Uint8Array(32),
      content.subarray(0, 12),
      content.subarray(12),
      concatBytes(binding, await provider.sha256(header)),
    );
    const step = sealedBoxVectors.cases.find((c) => c.name === 'single')?.steps[0];
    if (!step || !('plaintext' in step)) throw new Error('no plaintext for "single"');
    const payload = bytes(step.plaintext);
    expect(plaintext.subarray(0, 4)).toStrictEqual(Uint8Array.of(0, 0, 0, payload.length));
    expect(plaintext.subarray(4, 4 + payload.length)).toStrictEqual(payload);
  });

  it('opens what it seals, in order, and the encapsulation is 1120 bytes', async () => {
    const { sender, context } = await pair();
    expect(sender.encapsulation).toHaveLength(ENCAPSULATION_LENGTH);
    for (const message of ['first', 'second', '']) {
      const sealed = await sender.context.seal(AAD, text(message));
      expect(sealed).toHaveLength(message.length + 16);
      expect(await context.open(AAD, sealed)).toStrictEqual(text(message));
    }
  });

  it('opens nothing under another info, associated data or key', async () => {
    const { recipient, sender } = await pair();
    const sealed = await sender.context.seal(AAD, text('payload'));
    const otherInfo = await provider.setupRecipient(
      recipient.privateKey,
      sender.encapsulation,
      text('other'),
    );
    expect(await otherInfo.open(AAD, sealed)).toBeNull();
    const other = await provider.generateDecapsulationKey();
    const otherKey = await provider.setupRecipient(other.privateKey, sender.encapsulation, INFO);
    expect(await otherKey.open(AAD, sealed)).toBeNull();
    const context = await provider.setupRecipient(recipient.privateKey, sender.encapsulation, INFO);
    expect(await context.open(text('other'), sealed)).toBeNull();
    expect(await context.open(AAD, sealed)).toStrictEqual(text('payload'));
  });

  it('moves the sequence only when a ciphertext opens', async () => {
    const { sender, context } = await pair();
    const first = await sender.context.seal(AAD, text('first'));
    const second = await sender.context.seal(AAD, text('second'));
    const tampered = new Uint8Array(first);
    tampered[0] = (tampered[0] ?? 0) ^ 1;
    expect(await context.open(AAD, tampered)).toBeNull();
    expect(await context.open(AAD, first.subarray(0, 15))).toBeNull();
    expect(await context.open(AAD, new Uint8Array(0))).toBeNull();
    expect(await context.open(AAD, second)).toBeNull();
    expect(await context.open(AAD, first)).toStrictEqual(text('first'));
    expect(await context.open(AAD, first)).toBeNull();
    expect(await context.open(AAD, second)).toStrictEqual(text('second'));
  });

  it('takes calls in the order they are made, without waiting for each', async () => {
    const { sender, context } = await pair();
    const messages = Array.from({ length: 8 }, (_, index) => text(`message ${index}`));
    const sealed = await Promise.all(messages.map((m) => sender.context.seal(AAD, m)));
    const opened = await Promise.all(sealed.map((s) => context.open(AAD, s)));
    expect(opened).toStrictEqual(messages);
  });

  it('refuses an encapsulation of the wrong length', async () => {
    const { privateKey, encapsulation } = await seeded();
    for (const wrong of [
      encapsulation.subarray(1),
      concatBytes(encapsulation, Uint8Array.of(0)),
      new Uint8Array(0),
    ]) {
      await expect(provider.setupRecipient(privateKey, wrong, INFO)).rejects.toThrow(RangeError);
    }
  });

  it.each(Object.entries(SMALL_ORDER))('refuses an X25519 share at %s', async (_, u) => {
    const { privateKey, encapsulation } = await seeded();
    await expect(
      provider.setupRecipient(privateKey, withX25519(encapsulation, u), INFO),
    ).rejects.toThrow();
  });

  it.each(Object.entries(NONCANONICAL))(
    'decapsulates, and sets up a context for, an X25519 share at %s',
    async (_, nonCanonical) => {
      const { privateKey, encapsulation } = await seeded();
      const share = withX25519(encapsulation, nonCanonical(encapsulation.subarray(-32)));
      const secret = await provider.decapsulate(privateKey, share);
      expect(secret).toHaveLength(32);
      expect(secret).not.toStrictEqual(bytes(VECTOR.ss));
      await provider.setupRecipient(privateKey, share, INFO);
    },
  );

  it('sets up a context, which opens nothing, for an ML-KEM ciphertext not made for the key', async () => {
    const { recipient, sender } = await pair();
    const sealed = await sender.context.seal(AAD, text('payload'));
    const altered = new Uint8Array(sender.encapsulation);
    altered[0] = (altered[0] ?? 0) ^ 1;
    const context = await provider.setupRecipient(recipient.privateKey, altered, INFO);
    expect(await context.open(AAD, sealed)).toBeNull();
  });

  it('releases contexts after the calls made before, and refuses calls after', async () => {
    const { sender, context } = await pair();
    const sealing = sender.context.seal(AAD, text('before'));
    const released = sender.context.release();
    const sealed = await sealing;
    await released;
    await expect(sender.context.seal(AAD, text('after'))).rejects.toThrow();
    await sender.context.release();

    const opening = context.open(AAD, sealed);
    const releasing = context.release();
    expect(await opening).toStrictEqual(text('before'));
    await releasing;
    expect(await outcome(context.open(AAD, sealed))).toBe('rejected');
    await context.release();
  });

  it('releases a decapsulation key idempotently, and uses it no more', async () => {
    const { recipient, sender } = await pair();
    await provider.releaseDecapsulationKey(recipient.privateKey);
    await provider.releaseDecapsulationKey(recipient.privateKey);
    await expect(
      provider.setupRecipient(recipient.privateKey, sender.encapsulation, INFO),
    ).rejects.toThrow(TypeError);
    await expect(provider.decapsulate(recipient.privateKey, sender.encapsulation)).rejects.toThrow(
      TypeError,
    );
  });
});

describe('AES-256-GCM in the vector provider', () => {
  const key = new Uint8Array(32).fill(7);
  const nonce = new Uint8Array(12).fill(1);

  it('opens what it seals, and nothing altered', async () => {
    const sealed = await provider.aesGcmSeal(key, nonce, text('content'), AAD);
    expect(sealed).toHaveLength(7 + 16);
    expect(await provider.aesGcmOpen(key, nonce, sealed, AAD)).toStrictEqual(text('content'));
    const tampered = new Uint8Array(sealed);
    tampered[tampered.length - 1] = (tampered.at(-1) ?? 0) ^ 1;
    await expect(provider.aesGcmOpen(key, nonce, tampered, AAD)).rejects.toThrow();
    await expect(provider.aesGcmOpen(key, nonce, sealed, text('other'))).rejects.toThrow();
  });

  it('refuses a key or nonce of the wrong length', async () => {
    await expect(provider.aesGcmSeal(key.subarray(1), nonce, text('x'), AAD)).rejects.toThrow(
      RangeError,
    );
    await expect(provider.aesGcmSeal(key, nonce.subarray(1), text('x'), AAD)).rejects.toThrow(
      RangeError,
    );
  });
});
