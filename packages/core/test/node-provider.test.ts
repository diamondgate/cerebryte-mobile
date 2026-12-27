import { describe, expect, it } from 'vitest';
import vector from '../../../spec/engine/rfc10073-mldsa65-ecdsa-p256-sha512.json' with { type: 'json' };
import signedObjects from '../../../spec/engine/signed-object.json' with { type: 'json' };
import { fromHex } from '../src/bytes';
import { MAX_RANDOM_BYTES } from '../src/crypto/provider';
import {
  derFromRaw,
  messageRepresentative,
  MLDSA_SIGNATURE_LENGTH,
  nodeProvider,
} from './node-provider';

const { verify, checkPublicKey } = nodeProvider;
const { atob } = globalThis as unknown as { atob(data: string): string };
const bytes = (base64: string) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
const concat = (...parts: ArrayLike<number>[]) =>
  Uint8Array.from(parts.flatMap((part) => Array.from(part)));
const flip = (data: Uint8Array, index: number) => {
  const copy = new Uint8Array(data);
  copy[index] = (copy[index] ?? 0) ^ 0x01;
  return copy;
};

const message = bytes(vector.m);
const context = bytes(vector.ctx);
const publicKey = bytes(vector.pk);
const signature = bytes(vector.s);
const signatureWithContext = bytes(vector.sWithContext);
const empty = new Uint8Array(0);

const MLDSA_PUBLIC_KEY_LENGTH = 1952;
const mldsaHalf = (sig: Uint8Array) => sig.subarray(0, MLDSA_SIGNATURE_LENGTH);
const ecdsaHalf = (sig: Uint8Array) => sig.subarray(MLDSA_SIGNATURE_LENGTH);
const withEcdsa = (sig: Uint8Array, der: ArrayLike<number>) => concat(mldsaHalf(sig), der);

// secp256r1 field prime p, group order n and coefficient b (SEC 2 §2.4.2).
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

const toBigInt = (data: ArrayLike<number>) =>
  Array.from(data).reduce((acc, byte) => (acc << 8n) | BigInt(byte), 0n);
const fixed32 = (value: bigint) => fromHex(value.toString(16).padStart(64, '0'));

/** Minimal DER INTEGER for a non-negative value, written independently of the provider. */
function derInteger(value: bigint): number[] {
  let content = Array.from(fixed32(value));
  while (content.length > 1 && content[0] === 0) content = content.slice(1);
  if ((content[0] ?? 0) & 0x80) content = [0, ...content];
  return [0x02, content.length, ...content];
}
const derSequence = (...parts: number[][]) => [0x30, parts.flat().length, ...parts.flat()];

/** (r, s) from a canonical ECDSA-Sig-Value. */
function scalars(der: Uint8Array): { r: bigint; s: bigint; rContent: Uint8Array } {
  const rLength = der[3] ?? 0;
  const rContent = der.subarray(4, 4 + rLength);
  return { r: toBigInt(rContent), s: toBigInt(der.subarray(4 + rLength + 2)), rContent };
}
const isHighS = (sig: Uint8Array) => 2n * scalars(ecdsaHalf(sig)).s > N;

describe('the Node provider with the RFC 10073 Appendix E vector', () => {
  it('has the sizes the vector file states', () => {
    expect(publicKey.length).toBe(2017);
    for (const sig of [signature, signatureWithContext]) {
      expect(mldsaHalf(sig).length).toBe(3309);
      expect(ecdsaHalf(sig).length).toBeGreaterThanOrEqual(8);
      expect(ecdsaHalf(sig).length).toBeLessThanOrEqual(72);
    }
  });

  it('accepts the public key', async () => {
    expect(await checkPublicKey(publicKey)).toBe(true);
  });

  it('verifies s over an empty context', async () => {
    expect(await verify(publicKey, signature, message, empty)).toBe(true);
  });

  it('verifies sWithContext over ctx, although its ECDSA half is high-S', async () => {
    expect(isHighS(signatureWithContext)).toBe(true);
    expect(await verify(publicKey, signatureWithContext, message, context)).toBe(true);
  });

  it("refuses each signature under the other's context", async () => {
    expect(await verify(publicKey, signature, message, context)).toBe(false);
    expect(await verify(publicKey, signatureWithContext, message, empty)).toBe(false);
  });

  // Signatures are malleable, so their bytes must never be used as identifiers.
  it('verifies the mirror (r, n - s) of each signature', async () => {
    for (const [sig, ctx] of [
      [signature, empty],
      [signatureWithContext, context],
    ] as const) {
      const { r, s } = scalars(ecdsaHalf(sig));
      const mirrored = withEcdsa(sig, derSequence(derInteger(r), derInteger(N - s)));
      expect(mirrored).not.toStrictEqual(sig);
      expect(isHighS(mirrored)).not.toBe(isHighS(sig));
      expect(await verify(publicKey, mirrored, message, ctx)).toBe(true);
    }
  });
});

describe('the Node provider with tampered input', () => {
  it.each([0, 100, MLDSA_SIGNATURE_LENGTH - 1])(
    'refuses a flipped byte %i in the ML-DSA half',
    async (index) => {
      expect(await verify(publicKey, flip(signature, index), message, empty)).toBe(false);
    },
  );

  it('refuses a flipped byte inside r or s that keeps the DER canonical', async () => {
    const der = ecdsaHalf(signature);
    const { r, s, rContent } = scalars(der);
    const flippedR = derSequence(derInteger(toBigInt(flip(rContent, 10))), derInteger(s));
    const flippedS = derSequence(derInteger(r), derInteger(s ^ (1n << 80n)));
    expect(flippedR).toStrictEqual(Array.from(flip(der, 4 + 10)));
    for (const ecdsa of [flippedR, flippedS]) {
      expect(await verify(publicKey, withEcdsa(signature, ecdsa), message, empty)).toBe(false);
    }
  });

  it('refuses a flipped byte in the message or the context', async () => {
    expect(await verify(publicKey, signature, flip(message, 0), empty)).toBe(false);
    expect(await verify(publicKey, signature, concat(message, [0]), empty)).toBe(false);
    expect(await verify(publicKey, signatureWithContext, message, flip(context, 0))).toBe(false);
    expect(await verify(publicKey, signatureWithContext, message, context.subarray(1))).toBe(false);
  });

  it('refuses the ML-DSA half of one signature with the ECDSA half of the other', async () => {
    const mixed = concat(mldsaHalf(signature), ecdsaHalf(signatureWithContext));
    expect(await verify(publicKey, mixed, message, empty)).toBe(false);
    expect(await verify(publicKey, mixed, message, context)).toBe(false);
  });

  it('refuses the signature under a key with either half flipped, or another key', async () => {
    const signer = signedObjects.verifier.signers[0];
    if (!signer) throw new Error('signed-object.json has no signers');
    const other = bytes(signer.identity_public_key);
    const otherMldsa = concat(other.subarray(0, MLDSA_PUBLIC_KEY_LENGTH), publicKey.subarray(-65));
    const otherEcdsa = concat(publicKey.subarray(0, MLDSA_PUBLIC_KEY_LENGTH), other.subarray(-65));
    for (const key of [flip(publicKey, 0), other, otherMldsa, otherEcdsa]) {
      expect(await checkPublicKey(key)).toBe(true);
      expect(await verify(key, signature, message, empty)).toBe(false);
    }
  });
});

describe('the Node provider with malformed input', () => {
  const mldsaKey = publicKey.subarray(0, MLDSA_PUBLIC_KEY_LENGTH);
  const yParity = (publicKey[publicKey.length - 1] ?? 0) & 1;

  it.each([
    ['one byte short', publicKey.subarray(0, -1)],
    ['one byte long', concat(publicKey, [0])],
    ['empty', empty],
    ['only the ML-DSA half', mldsaKey],
    ['a compressed point', concat(mldsaKey, [0x02 | yParity], publicKey.subarray(1953, 1985))],
    [
      'an uncompressed point under the prefix 0x02',
      concat(mldsaKey, [0x02], publicKey.subarray(-64)),
    ],
    // Node imports a hybrid point; the engine's x9.63 parser does not.
    ['a hybrid point', concat(mldsaKey, [0x06 | yParity], publicKey.subarray(-64))],
    ['the point at infinity', concat(mldsaKey, [0x00], new Uint8Array(64))],
    ['a point off the curve', flip(publicKey, publicKey.length - 1)],
  ])('refuses a public key that is %s, as checkPublicKey and verify', async (_, key) => {
    expect(await checkPublicKey(key)).toBe(false);
    expect(await verify(key, signature, message, empty)).toBe(false);
  });

  it('refuses a point whose x coordinate is x + p, and accepts the canonical point', async () => {
    const { x, y } = pointWithSmallX();
    const canonical = concat(mldsaKey, [0x04], fixed32(x), fixed32(y));
    const shifted = concat(mldsaKey, [0x04], fixed32(x + P), fixed32(y));
    expect(await checkPublicKey(canonical)).toBe(true);
    expect(await checkPublicKey(shifted)).toBe(false);
  });

  it('refuses anything but a Uint8Array, never rejecting', async () => {
    for (const other of [publicKey.buffer, Array.from(publicKey), undefined, 'key']) {
      expect(await checkPublicKey(other as unknown as Uint8Array)).toBe(false);
      expect(await verify(other as unknown as Uint8Array, signature, message, empty)).toBe(false);
      expect(await verify(publicKey, other as unknown as Uint8Array, message, empty)).toBe(false);
      expect(await verify(publicKey, signature, other as unknown as Uint8Array, empty)).toBe(false);
      expect(await verify(publicKey, signature, message, other as unknown as Uint8Array)).toBe(
        false,
      );
    }
  });

  const der = ecdsaHalf(signature);
  const { r, s } = scalars(der);
  const rInt = derInteger(r);
  const sInt = derInteger(s);
  const content = [...rInt, ...sInt];

  // These cases keep the vector's r and s, so only the encoding check can refuse them.
  it("keeps the vector's r and s, whose r has its high bit set", async () => {
    expect(r >= 2n ** 255n).toBe(true);
    expect(
      await verify(publicKey, withEcdsa(signature, derSequence(rInt, sInt)), message, empty),
    ).toBe(true);
  });

  it.each([
    ['empty', empty],
    ['only the ML-DSA half', mldsaHalf(signature)],
    ['shorter than the smallest DER ECDSA half', signature.subarray(0, MLDSA_SIGNATURE_LENGTH + 7)],
    ['missing its last byte', signature.subarray(0, -1)],
    ['missing its first byte', signature.subarray(1)],
    ['followed by a trailing byte', concat(signature, [0])],
  ])('refuses a signature that is %s', async (_, sig) => {
    expect(await verify(publicKey, sig, message, empty)).toBe(false);
  });

  it.each([
    ['a long-form sequence length', [0x30, 0x81, content.length, ...content]],
    ['a wrong outer tag', [0x31, content.length, ...content]],
    ['a wrong integer tag', derSequence([0x03, ...rInt.slice(1)], sInt)],
    ['a negative r', derSequence([0x02, 0x01, 0xff], sInt)],
    [
      'r without the zero byte its high bit needs, which reads as negative',
      derSequence([0x02, 0x20, ...fixed32(r)], sInt),
    ],
    [
      'a non-minimal leading zero on r',
      derSequence([0x02, rInt.length - 1, 0x00, ...rInt.slice(2)], sInt),
    ],
    ['a non-minimal zero', derSequence([0x02, 0x02, 0x00, 0x00], sInt)],
    ['an empty integer', derSequence([0x02, 0x00], sInt)],
    ['a long-form integer length', derSequence([0x02, 0x81, ...rInt.slice(1)], sInt)],
    ['an r of 2^256', derSequence([0x02, 0x21, 0x01, ...new Array<number>(32).fill(0)], sInt)],
    ['a P-384-sized r', derSequence(derInteger(2n ** 383n + 1n), sInt)],
    ['a sequence length one too long', [0x30, content.length + 1, ...content]],
    ['a sequence length one too short', [0x30, content.length - 1, ...content]],
    ['a trailing byte inside the sequence', [0x30, content.length + 1, ...content, 0x00]],
    ['a third integer', derSequence(rInt, sInt, [0x02, 0x01, 0x01])],
    ['only one integer', derSequence(rInt)],
  ])('refuses an ECDSA half with %s', async (_, ecdsa) => {
    expect(await verify(publicKey, withEcdsa(signature, ecdsa), message, empty)).toBe(false);
  });

  it('refuses, never rejecting, a context of 256 bytes; accepts its length up to 255', async () => {
    expect(await verify(publicKey, signature, message, new Uint8Array(256))).toBe(false);
    expect(await verify(publicKey, signature, message, new Uint8Array(255))).toBe(false);
  });
});

// Canonical DER of a scalar outside [1, n - 1] is well formed; the ECDSA check refuses it.
describe('the Node provider with well-formed out-of-range scalars', () => {
  const { r, s } = scalars(ecdsaHalf(signature));

  it.each([
    ['r = 0', 0n, s],
    ['s = 0', r, 0n],
    ['r = n', N, s],
    ['s = n', r, N],
  ])('resolves false for %s', async (_, rValue, sValue) => {
    const ecdsa = derSequence(derInteger(rValue), derInteger(sValue));
    expect(await verify(publicKey, withEcdsa(signature, ecdsa), message, empty)).toBe(false);
  });
});

// RFC 10073 Appendix D, as in the engine's tests: M' for M = 00..09, without and with an 8-byte ctx.
const prefixHex = '436f6d706f73697465416c676f726974686d5369676e61747572657332303235';
const labelHex = '434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132';
const appendixDPreHash =
  '0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f' +
  '202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533';

describe('messageRepresentative', () => {
  it.each([
    ['', `${prefixHex}${labelHex}00${appendixDPreHash}`],
    ['0813061205162623', `${prefixHex}${labelHex}080813061205162623${appendixDPreHash}`],
  ])('matches RFC 10073 Appendix D for ctx %j', async (ctxHex, expected) => {
    const representative = await messageRepresentative(
      fromHex('00010203040506070809'),
      fromHex(ctxHex),
    );
    expect(representative).toStrictEqual(fromHex(expected));
  });
});

describe('the Node provider signing', () => {
  const key = nodeProvider.generateSigningKey();

  it('makes a 2017-byte public key that passes its own check', async () => {
    const publicKey = await nodeProvider.signingPublicKey(await key);
    expect(publicKey.length).toBe(2017);
    expect(publicKey[1952]).toBe(0x04);
    expect(await checkPublicKey(publicKey)).toBe(true);
  });

  // len(ctx) is a full byte: contexts of 128 bytes and more must not lose its top bit.
  it.each([0, 1, 127, 128, 255])('signs and verifies over a %i-byte context', async (length) => {
    const handle = await key;
    const ctx = new Uint8Array(length).fill(0x61);
    const sig = await nodeProvider.sign(handle, message, ctx);
    expect(mldsaHalf(sig).length).toBe(3309);
    expect(ecdsaHalf(sig).length).toBeGreaterThanOrEqual(8);
    expect(ecdsaHalf(sig).length).toBeLessThanOrEqual(72);
    const publicKey = await nodeProvider.signingPublicKey(handle);
    expect(await verify(publicKey, sig, message, ctx)).toBe(true);
    expect(await verify(publicKey, sig, message, flip(ctx, length - 1))).toBe(length === 0);
  });

  it('refuses to sign under a context of 256 bytes', async () => {
    await expect(nodeProvider.sign(await key, message, new Uint8Array(256))).rejects.toThrow(
      RangeError,
    );
  });

  it('signs hedged: two signatures of one message differ in both halves', async () => {
    const handle = await key;
    const [a, b] = await Promise.all([
      nodeProvider.sign(handle, message, empty),
      nodeProvider.sign(handle, message, empty),
    ]);
    expect(mldsaHalf(a)).not.toStrictEqual(mldsaHalf(b));
    expect(ecdsaHalf(a)).not.toStrictEqual(ecdsaHalf(b));
  });

  it.each([
    ['r', 0],
    ['s', 32],
  ])('encodes a raw %s with a leading zero byte as a minimal integer', (_, offset) => {
    const raw = new Uint8Array(64).fill(0x91);
    raw[offset] = 0;
    const expected = derSequence(
      derInteger(toBigInt(raw.subarray(0, 32))),
      derInteger(toBigInt(raw.subarray(32))),
    );
    expect(Array.from(derFromRaw(raw))).toStrictEqual(expected);
    expect(expected.length).toBe(2 + 35 + 34);
  });

  // About 1 in 256 signatures has a top zero byte in r (or s); 4096 tries miss with p < 1e-6.
  it.each(['r', 's'] as const)(
    'verifies a signature whose %s is 31 bytes or shorter',
    async (which) => {
      const handle = await key;
      const publicKey = await nodeProvider.signingPublicKey(handle);
      for (let attempt = 0; attempt < 4096; attempt++) {
        const sig = await nodeProvider.sign(handle, message, empty);
        if (scalars(ecdsaHalf(sig))[which] < 2n ** 248n) {
          expect(await verify(publicKey, sig, message, empty)).toBe(true);
          return;
        }
      }
      throw new Error('no short scalar in 4096 signatures');
    },
  );

  it('rejects a random length that is not a non-negative integer', async () => {
    for (const length of [-1, 1.5, NaN, Infinity]) {
      await expect(nodeProvider.randomBytes(length)).rejects.toThrow(RangeError);
    }
    expect((await nodeProvider.randomBytes(0)).length).toBe(0);
    expect((await nodeProvider.randomBytes(65_537)).length).toBe(65_537);
  });

  it('takes at most 1 MiB of random bytes a call', async () => {
    expect(MAX_RANDOM_BYTES).toBe(1_048_576);
    expect((await nodeProvider.randomBytes(MAX_RANDOM_BYTES)).length).toBe(MAX_RANDOM_BYTES);
    await expect(nodeProvider.randomBytes(MAX_RANDOM_BYTES + 1)).rejects.toThrow(RangeError);
  });
});

// Node's Buffer.prototype.slice returns a view, so only a real copy protects the provider.
describe('the Node provider with Buffers the caller changes after the call', () => {
  const NodeBuffer = (globalThis as { Buffer?: { from(data: Uint8Array): Uint8Array } }).Buffer;
  const buffer = (data: Uint8Array) => {
    if (!NodeBuffer) throw new Error('core tests run on Node, which has Buffer');
    return NodeBuffer.from(data);
  };
  const toggle = (data: Uint8Array, index: number) => {
    data[index] = (data[index] ?? 0) ^ 0x01;
  };

  it('does not verify a message changed to the signed one after the call', async () => {
    const msg = buffer(flip(message, 0));
    const result = verify(buffer(publicKey), buffer(signature), msg, buffer(empty));
    toggle(msg, 0);
    expect(await result).toBe(false);
  });

  it('does not verify a context changed to the signed one after the call', async () => {
    const ctx = buffer(flip(context, 0));
    const result = verify(buffer(publicKey), buffer(signatureWithContext), buffer(message), ctx);
    toggle(ctx, 0);
    expect(await result).toBe(false);
  });

  it('refuses a malformed DER half fixed after the call', async () => {
    const sig = buffer(signature);
    sig[MLDSA_SIGNATURE_LENGTH] = 0x31;
    const result = verify(buffer(publicKey), sig, buffer(message), buffer(empty));
    sig[MLDSA_SIGNATURE_LENGTH] = 0x30;
    expect(await result).toBe(false);
  });

  it('refuses an off-curve public key fixed after the call', async () => {
    const key = buffer(flip(publicKey, publicKey.length - 1));
    const result = checkPublicKey(key);
    toggle(key, key.length - 1);
    expect(await result).toBe(false);
  });
});

/** The P-256 point with the smallest x, so x + p still fits in 32 bytes. p ≡ 3 (mod 4). */
function pointWithSmallX(): { x: bigint; y: bigint } {
  const power = (base: bigint, exponent: bigint) => {
    let result = 1n;
    for (let b = base % P, e = exponent; e > 0n; e >>= 1n, b = (b * b) % P) {
      if (e & 1n) result = (result * b) % P;
    }
    return result;
  };
  for (let x = 0n; ; x++) {
    const rhs = (((x * x * x - 3n * x + B) % P) + P) % P;
    const y = power(rhs, (P + 1n) / 4n);
    if ((y * y) % P === rhs) return { x, y };
  }
}
