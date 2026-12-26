// A test-only CryptoProvider over Node's WebCrypto (Node 24.8 or later, for ML-DSA-65 with a
// context): the RFC 10073 MLDSA65-ECDSA-P256-SHA512 composite signature, the hashes and random bytes.
// Never exported from the package and never imported by production code; the app's provider is
// native. Keys are generated per run, and private keys are not extractable.
import { concatBytes, copyBytes, equalBytes } from '../src/bytes';
import { MAX_RANDOM_BYTES } from '../src/crypto/provider';
import type { CryptoProvider } from '../src/crypto/provider';

// The core's TypeScript lib has no WebCrypto, so the provider describes the calls it makes.
interface WebCryptoKey {
  readonly type: string;
}
type KeyAlgorithm = { name: 'ML-DSA-65' } | { name: 'ECDSA'; namedCurve: 'P-256' };
type SignAlgorithm =
  { name: 'ML-DSA-65'; context: Uint8Array } | { name: 'ECDSA'; hash: 'SHA-256' };
type Format = 'raw-public' | 'raw';
interface Subtle {
  generateKey(
    algorithm: KeyAlgorithm,
    extractable: false,
    usages: ['sign', 'verify'],
  ): Promise<{ publicKey: WebCryptoKey; privateKey: WebCryptoKey }>;
  importKey(
    format: Format,
    data: Uint8Array,
    algorithm: KeyAlgorithm,
    extractable: true,
    usages: ['verify'],
  ): Promise<WebCryptoKey>;
  exportKey(format: Format, key: WebCryptoKey): Promise<ArrayBuffer>;
  sign(algorithm: SignAlgorithm, key: WebCryptoKey, data: Uint8Array): Promise<ArrayBuffer>;
  verify(
    algorithm: SignAlgorithm,
    key: WebCryptoKey,
    signature: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;
  digest(algorithm: 'SHA-256' | 'SHA-512', data: Uint8Array): Promise<ArrayBuffer>;
}
const webCrypto = (
  globalThis as unknown as {
    crypto: { subtle: Subtle; getRandomValues(array: Uint8Array): Uint8Array };
  }
).crypto;
const { subtle } = webCrypto;

const ascii = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));
/** RFC 10073 §2.2. */
const PREFIX = ascii('CompositeAlgorithmSignatures2025');
/** Bound into M' and also passed to ML-DSA as its own context (RFC 10073 §3.2, steps 2 and 4). */
const LABEL = ascii('COMPSIG-MLDSA65-ECDSA-P256-SHA512');
/** len(ctx) is a single byte. */
const MAX_CONTEXT_LENGTH = 255;
const MLDSA_PUBLIC_KEY_LENGTH = 1952;
export const MLDSA_SIGNATURE_LENGTH = 3309;
/** Uncompressed X9.62 point: 0x04 || x || y. */
const ECDSA_PUBLIC_KEY_LENGTH = 65;
const P256_SCALAR_LENGTH = 32;
const MLDSA: KeyAlgorithm = { name: 'ML-DSA-65' };
const ECDSA: KeyAlgorithm = { name: 'ECDSA', namedCurve: 'P-256' };
const MLDSA_SIGNING: SignAlgorithm = { name: 'ML-DSA-65', context: LABEL };
/** ecdsa-with-SHA256: WebCrypto hashes M' with SHA-256 and signs as raw r || s. */
const ECDSA_SIGNING: SignAlgorithm = { name: 'ECDSA', hash: 'SHA-256' };
/** getRandomValues fills at most 65536 bytes a call. */
const RANDOM_CHUNK = 65_536;

/** The provider's opaque signing key handle. */
export interface NodeSigningKey {
  readonly mldsa: WebCryptoKey;
  readonly ecdsa: WebCryptoKey;
  readonly publicKey: Uint8Array;
}

export type NodeProvider = Pick<
  CryptoProvider<NodeSigningKey, never>,
  | 'generateSigningKey'
  | 'signingPublicKey'
  | 'sign'
  | 'checkPublicKey'
  | 'verify'
  | 'sha256'
  | 'sha512'
  | 'randomBytes'
>;

export const nodeProvider: NodeProvider = {
  async generateSigningKey() {
    const mldsa = await subtle.generateKey(MLDSA, false, ['sign', 'verify']);
    const ecdsa = await subtle.generateKey(ECDSA, false, ['sign', 'verify']);
    return {
      mldsa: mldsa.privateKey,
      ecdsa: ecdsa.privateKey,
      publicKey: concatBytes(
        new Uint8Array(await subtle.exportKey('raw-public', mldsa.publicKey)),
        new Uint8Array(await subtle.exportKey('raw', ecdsa.publicKey)),
      ),
    };
  },

  async signingPublicKey(key) {
    return new Uint8Array(key.publicKey);
  },

  async sign(key, message, context) {
    const representative = await messageRepresentative(
      copyBytes(message, 'sign: message'),
      copyBytes(context, 'sign: context'),
    );
    if (!representative) throw new RangeError('sign: context is longer than 255 bytes');
    const mldsa = new Uint8Array(await subtle.sign(MLDSA_SIGNING, key.mldsa, representative));
    const raw = new Uint8Array(await subtle.sign(ECDSA_SIGNING, key.ecdsa, representative));
    return concatBytes(mldsa, derFromRaw(raw));
  },

  async checkPublicKey(publicKey) {
    return (await importPublicKey(publicKey)) !== null;
  },

  async verify(publicKey, signature, message, context) {
    try {
      // Copies, so the bytes checked are the bytes verified even if the caller reuses its buffers.
      const sig = copyBytes(signature, 'signature');
      const msg = copyBytes(message, 'message');
      const ctx = copyBytes(context, 'context');
      const keys = await importPublicKey(publicKey);
      if (!keys) return false;
      const representative = await messageRepresentative(msg, ctx);
      if (!representative || sig.length < MLDSA_SIGNATURE_LENGTH) return false;
      const ecdsaSignature = rawFromStrictDer(sig.subarray(MLDSA_SIGNATURE_LENGTH));
      if (!ecdsaSignature) return false;
      const mldsaSignature = sig.subarray(0, MLDSA_SIGNATURE_LENGTH);
      return (
        (await subtle.verify(MLDSA_SIGNING, keys.mldsa, mldsaSignature, representative)) &&
        (await subtle.verify(ECDSA_SIGNING, keys.ecdsa, ecdsaSignature, representative))
      );
    } catch {
      return false;
    }
  },

  async sha256(data) {
    return new Uint8Array(await subtle.digest('SHA-256', copyBytes(data, 'sha256: data')));
  },

  async sha512(data) {
    return new Uint8Array(await subtle.digest('SHA-512', copyBytes(data, 'sha512: data')));
  },

  async randomBytes(length) {
    if (!Number.isSafeInteger(length) || length < 0) {
      throw new RangeError('randomBytes: length is not a non-negative integer');
    }
    if (length > MAX_RANDOM_BYTES) {
      throw new RangeError(`randomBytes: length is over ${MAX_RANDOM_BYTES}`);
    }
    const bytes = new Uint8Array(length);
    for (let offset = 0; offset < length; offset += RANDOM_CHUNK) {
      webCrypto.getRandomValues(bytes.subarray(offset, offset + RANDOM_CHUNK));
    }
    return bytes;
  },
};

/**
 * M' := Prefix || Label || len(ctx) || ctx || SHA-512(M) (RFC 10073 §2.2), or null for a context
 * longer than 255 bytes. Exported for the provider's own tests.
 */
export async function messageRepresentative(
  message: Uint8Array,
  context: Uint8Array,
): Promise<Uint8Array<ArrayBuffer> | null> {
  if (context.length > MAX_CONTEXT_LENGTH) return null;
  const preHash = await nodeProvider.sha512(message);
  return concatBytes(PREFIX, LABEL, Uint8Array.of(context.length), context, preHash);
}

/**
 * Both halves of mldsaPK || tradPK (RFC 10073 §4.1), or null unless the bytes are the canonical
 * 2017-byte encoding: each half imports and re-exports to exactly the bytes given, as the engine's
 * CompositePublicKey requires. That refuses a compressed or hybrid point, which Node imports, a point
 * off the curve and coordinates of p or more. Never rejects.
 */
async function importPublicKey(
  publicKey: Uint8Array,
): Promise<{ mldsa: WebCryptoKey; ecdsa: WebCryptoKey } | null> {
  try {
    const bytes = copyBytes(publicKey, 'public key');
    if (
      bytes.length !== MLDSA_PUBLIC_KEY_LENGTH + ECDSA_PUBLIC_KEY_LENGTH ||
      bytes[MLDSA_PUBLIC_KEY_LENGTH] !== 0x04
    ) {
      return null;
    }
    const mldsaBytes = bytes.subarray(0, MLDSA_PUBLIC_KEY_LENGTH);
    const ecdsaBytes = bytes.subarray(MLDSA_PUBLIC_KEY_LENGTH);
    const mldsa = await subtle.importKey('raw-public', mldsaBytes, MLDSA, true, ['verify']);
    const ecdsa = await subtle.importKey('raw', ecdsaBytes, ECDSA, true, ['verify']);
    const reencoded = concatBytes(
      new Uint8Array(await subtle.exportKey('raw-public', mldsa)),
      new Uint8Array(await subtle.exportKey('raw', ecdsa)),
    );
    return equalBytes(reencoded, bytes) ? { mldsa, ecdsa } : null;
  } catch {
    return null;
  }
}

/**
 * `SEQUENCE { INTEGER r, INTEGER s }` as the raw r || s WebCrypto verifies, or null unless the DER
 * re-encodes to exactly the bytes given: short-form lengths, minimal non-negative integers of at
 * most 32 bytes, nothing after the sequence. The range of r and s is left to ECDSA, which refuses 0
 * and n or more.
 */
function rawFromStrictDer(der: Uint8Array): Uint8Array<ArrayBuffer> | null {
  if (der[0] !== 0x30 || der[1] !== der.length - 2) return null;
  const raw = new Uint8Array(2 * P256_SCALAR_LENGTH);
  let offset = 2;
  for (const target of [0, P256_SCALAR_LENGTH]) {
    const length = der[offset + 1];
    if (der[offset] !== 0x02 || length === undefined) return null;
    const content = der.subarray(offset + 2, offset + 2 + length);
    if (content.length !== length) return null;
    let start = 0;
    while (start < content.length && content[start] === 0) start++;
    const magnitude = content.subarray(start);
    if (magnitude.length > P256_SCALAR_LENGTH) return null;
    raw.set(magnitude, target + P256_SCALAR_LENGTH - magnitude.length);
    offset += 2 + length;
  }
  if (offset !== der.length) return null;
  return equalBytes(derFromRaw(raw), der) ? raw : null;
}

/** The minimal DER `SEQUENCE { INTEGER r, INTEGER s }` of a raw r || s. */
export function derFromRaw(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  const integers = concatBytes(
    derInteger(raw.subarray(0, P256_SCALAR_LENGTH)),
    derInteger(raw.subarray(P256_SCALAR_LENGTH)),
  );
  return concatBytes(Uint8Array.of(0x30, integers.length), integers);
}

function derInteger(magnitude: Uint8Array): Uint8Array<ArrayBuffer> {
  let start = 0;
  while (start < magnitude.length - 1 && magnitude[start] === 0) start++;
  const content = magnitude.subarray(start);
  const sign = (content[0] ?? 0) & 0x80 ? [0] : [];
  return concatBytes(Uint8Array.of(0x02, content.length + sign.length, ...sign), content);
}
