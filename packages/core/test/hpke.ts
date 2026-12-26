// Test-only X-Wing, HPKE (RFC 9180) base mode and AES-256-GCM, for the vector provider. X-Wing is
// @noble/post-quantum's ml_kem768_x25519, which matches every case of the engine's xwing.json
// (draft-connolly-cfrg-xwing-kem-06); HMAC-SHA256, AES-256-GCM and X25519 are Node's WebCrypto.
// HPKE's key schedule follows RFC 9180 sections 4, 5.1 and 5.2 in the suite of the engine's boxes
// and sessions, and is checked by opening what the engine sealed with CryptoKit. Never exported
// from the package and never imported by production code; the app's provider is native.
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { concatBytes, copyBytes } from '../src/bytes';
import type {
  DecapsulationKeyPair,
  HpkeRecipientContext,
  HpkeSender,
  HpkeSenderContext,
} from '../src/crypto/provider';

// The core's TypeScript lib has no WebCrypto, so this file describes the calls it makes.
interface WebCryptoKey {
  readonly type: string;
}
type ImportAlgorithm = { name: 'HMAC'; hash: 'SHA-256' } | { name: 'AES-GCM' } | { name: 'X25519' };
interface AesGcmParameters {
  name: 'AES-GCM';
  iv: Uint8Array;
  additionalData: Uint8Array;
  tagLength: 128;
}
interface Subtle {
  importKey(
    format: 'raw' | 'pkcs8',
    data: Uint8Array,
    algorithm: ImportAlgorithm,
    extractable: false,
    usages: ('sign' | 'encrypt' | 'decrypt' | 'deriveBits')[],
  ): Promise<WebCryptoKey>;
  sign(algorithm: 'HMAC', key: WebCryptoKey, data: Uint8Array): Promise<ArrayBuffer>;
  encrypt(algorithm: AesGcmParameters, key: WebCryptoKey, data: Uint8Array): Promise<ArrayBuffer>;
  decrypt(algorithm: AesGcmParameters, key: WebCryptoKey, data: Uint8Array): Promise<ArrayBuffer>;
  deriveBits(
    algorithm: { name: 'X25519'; public: WebCryptoKey },
    key: WebCryptoKey,
    length: 256,
  ): Promise<ArrayBuffer>;
}
const webCrypto = (
  globalThis as unknown as {
    crypto: { subtle: Subtle; getRandomValues(array: Uint8Array): Uint8Array };
  }
).crypto;
const { subtle } = webCrypto;

const ascii = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));

export const SEED_LENGTH = 32;
/** ML-KEM-768's 1184-byte encapsulation key, then the 32-byte X25519 public key. */
export const PUBLIC_KEY_LENGTH = 1216;
const MLKEM_PUBLIC_KEY_LENGTH = 1184;
/** The encoded vector t̂ of the ML-KEM key: 768 12-bit coefficients. The last 32 bytes are ρ. */
const ENCODED_T_LENGTH = 1152;
/** ML-KEM's modulus q. */
const MODULUS = 3329;
/** ML-KEM-768's 1088-byte ciphertext, then the 32-byte X25519 ephemeral public key. */
export const ENCAPSULATION_LENGTH = 1120;
const MLKEM_CIPHERTEXT_LENGTH = 1088;
const KEY_LENGTH = 32;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;
const HASH_LENGTH = 32;
/** KEM X-Wing (0x647a), KDF HKDF-SHA256 (0x0001), AEAD AES-256-GCM (0x0002). */
const SUITE_ID = concatBytes(ascii('HPKE'), Uint8Array.of(0x64, 0x7a, 0x00, 0x01, 0x00, 0x02));
const VERSION_LABEL = ascii('HPKE-v1');
const MODE_BASE = 0x00;
const EMPTY = new Uint8Array(0);
/** RFC 9180 section 5.2: a context seals or opens at most 2^96 - 1 messages. */
const SEQUENCE_LIMIT = (1n << BigInt(8 * NONCE_LENGTH)) - 1n;

/**
 * The vector provider's opaque X-Wing key handle. It holds the 32-byte seed, X-Wing's own private
 * key encoding, in a private field: nothing reads it but this module.
 */
export class XWingKey {
  #seed: Uint8Array | null;

  private constructor(seed: Uint8Array) {
    this.#seed = seed;
  }

  static fromSeed(seed: Uint8Array): DecapsulationKeyPair<XWingKey> {
    const bytes = copyBytes(seed, 'X-Wing seed');
    if (bytes.length !== SEED_LENGTH) throw new RangeError('X-Wing seed is not 32 bytes');
    // keygen may hand back its input as the secret key, so it gets a copy of its own.
    const { publicKey } = ml_kem768_x25519.keygen(new Uint8Array(bytes));
    return { privateKey: new XWingKey(bytes), publicKey: new Uint8Array(publicKey) };
  }

  /** The seed, or a TypeError for anything but a key this module made that is not released. */
  static seedOf(key: XWingKey): Uint8Array {
    if (!(key instanceof XWingKey) || !(#seed in key)) throw new TypeError('not an X-Wing key');
    if (!key.#seed) throw new TypeError('X-Wing key is released');
    return key.#seed;
  }

  /** Zeroes and drops the seed. Idempotent. */
  static release(key: XWingKey): void {
    if (!(key instanceof XWingKey) || !(#seed in key)) throw new TypeError('not an X-Wing key');
    key.#seed?.fill(0);
    key.#seed = null;
  }
}

export function generateKeyPair(): DecapsulationKeyPair<XWingKey> {
  const seed = webCrypto.getRandomValues(new Uint8Array(SEED_LENGTH));
  const pair = XWingKey.fromSeed(seed);
  seed.fill(0);
  return pair;
}

/** X-Wing's Decapsulate. ML-KEM rejects implicitly, so a wrong ciphertext gives another secret. */
export function decapsulate(key: XWingKey, encapsulation: Uint8Array): Uint8Array {
  const bytes = copyBytes(encapsulation, 'encapsulation');
  if (bytes.length !== ENCAPSULATION_LENGTH) throw new RangeError('encapsulation is not 1120 bytes');
  return new Uint8Array(ml_kem768_x25519.decapsulate(bytes, XWingKey.seedOf(key)));
}

/**
 * Whether HPKE will encapsulate to `publicKey`: 1216 bytes, every coefficient of the ML-KEM key
 * below q (FIPS 203 section 7.2), and an X25519 key that is not of small order. Never rejects.
 */
export async function checkEncapsulationKey(publicKey: Uint8Array): Promise<boolean> {
  try {
    const bytes = copyBytes(publicKey, 'public key');
    return (
      bytes.length === PUBLIC_KEY_LENGTH &&
      coefficientsBelowModulus(bytes.subarray(0, ENCODED_T_LENGTH)) &&
      !(await isSmallOrder(bytes.subarray(MLKEM_PUBLIC_KEY_LENGTH)))
    );
  } catch {
    return false;
  }
}

/** ByteDecode_12 (FIPS 203 algorithm 6) without the reduction: two coefficients per 3 bytes. */
function coefficientsBelowModulus(encoded: Uint8Array): boolean {
  for (let offset = 0; offset < encoded.length; offset += 3) {
    const [b0 = 0, b1 = 0, b2 = 0] = encoded.subarray(offset, offset + 3);
    if ((b0 | ((b1 & 0x0f) << 8)) >= MODULUS || ((b1 >> 4) | (b2 << 4)) >= MODULUS) return false;
  }
  return true;
}

/** 2^254 + 8: already clamped, so a multiple of the cofactor 8. */
const PROBE_SCALAR = Uint8Array.from({ length: 32 }, (_, index) =>
  index === 0 ? 0x08 : index === 31 ? 0x40 : 0,
);
/** PKCS #8 PrivateKeyInfo for X25519 (RFC 8410): this prefix, then the 32-byte scalar. */
const X25519_PKCS8_PREFIX = Uint8Array.of(
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
);
let probeKey: Promise<WebCryptoKey> | undefined;

/**
 * Whether X25519 of the fixed scalar and `u` is all zero, which, as the scalar is a multiple of the
 * cofactor, holds exactly when `u` is a point of small order or reduces to one. WebCrypto refuses
 * the all-zero output, so a refusal counts as small order too: the check fails closed.
 */
async function isSmallOrder(u: Uint8Array): Promise<boolean> {
  try {
    probeKey ??= subtle.importKey(
      'pkcs8',
      concatBytes(X25519_PKCS8_PREFIX, PROBE_SCALAR),
      { name: 'X25519' },
      false,
      ['deriveBits'],
    );
    const point = await subtle.importKey('raw', u, { name: 'X25519' }, false, []);
    const product = await subtle.deriveBits(
      { name: 'X25519', public: point },
      await probeKey,
      256,
    );
    return new Uint8Array(product).every((byte) => byte === 0);
  } catch {
    return true;
  }
}

/** RFC 9180 SetupBaseS. Rejects unless `checkEncapsulationKey` passes. */
export async function setupSender(
  recipientPublicKey: Uint8Array,
  info: Uint8Array,
): Promise<HpkeSender> {
  const publicKey = copyBytes(recipientPublicKey, 'recipient public key');
  const infoBytes = copyBytes(info, 'info');
  if (!(await checkEncapsulationKey(publicKey))) {
    throw new RangeError('setupSender: not a key HPKE will encapsulate to');
  }
  const { sharedSecret, cipherText } = ml_kem768_x25519.encapsulate(publicKey);
  try {
    const context = new SenderContext(await keySchedule(sharedSecret, infoBytes));
    return { encapsulation: new Uint8Array(cipherText), context };
  } finally {
    sharedSecret.fill(0);
  }
}

/**
 * RFC 9180 SetupBaseR. Rejects an encapsulation that is not 1120 bytes or whose X25519 part is of
 * small order, so that its Diffie-Hellman would give the all-zero secret.
 */
export async function setupRecipient(
  key: XWingKey,
  encapsulation: Uint8Array,
  info: Uint8Array,
): Promise<HpkeRecipientContext> {
  const bytes = copyBytes(encapsulation, 'encapsulation');
  const infoBytes = copyBytes(info, 'info');
  if (bytes.length !== ENCAPSULATION_LENGTH) {
    throw new RangeError('setupRecipient: encapsulation is not 1120 bytes');
  }
  if (await isSmallOrder(bytes.subarray(MLKEM_CIPHERTEXT_LENGTH))) {
    throw new RangeError('setupRecipient: the X25519 share is of small order');
  }
  const sharedSecret = decapsulate(key, bytes);
  try {
    return new RecipientContext(await keySchedule(sharedSecret, infoBytes));
  } finally {
    sharedSecret.fill(0);
  }
}

interface ContextKeys {
  readonly key: WebCryptoKey;
  readonly baseNonce: Uint8Array;
}

/** RFC 9180 KeySchedule in mode_base, with X-Wing's shared secret as HPKE's shared_secret. */
async function keySchedule(sharedSecret: Uint8Array, info: Uint8Array): Promise<ContextKeys> {
  const pskIdHash = await labeledExtract(EMPTY, 'psk_id_hash', EMPTY);
  const infoHash = await labeledExtract(EMPTY, 'info_hash', info);
  const context = concatBytes(Uint8Array.of(MODE_BASE), pskIdHash, infoHash);
  const secret = await labeledExtract(sharedSecret, 'secret', EMPTY);
  const keyBytes = await labeledExpand(secret, 'key', context, KEY_LENGTH);
  const baseNonce = await labeledExpand(secret, 'base_nonce', context, NONCE_LENGTH);
  secret.fill(0);
  const key = await subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
  keyBytes.fill(0);
  return { key, baseNonce };
}

function labeledExtract(salt: Uint8Array, label: string, ikm: Uint8Array) {
  return hmac(salt, concatBytes(VERSION_LABEL, SUITE_ID, ascii(label), ikm));
}

/** HKDF-Expand (RFC 5869 section 2.3) of LabeledExpand's info, for one block at most. */
async function labeledExpand(
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  if (length > HASH_LENGTH) throw new RangeError('labeledExpand: more than one block');
  const labeledInfo = concatBytes(
    Uint8Array.of(length >> 8, length & 0xff),
    VERSION_LABEL,
    SUITE_ID,
    ascii(label),
    info,
  );
  const block = await hmac(prk, concatBytes(labeledInfo, Uint8Array.of(1)));
  const output = block.slice(0, length);
  block.fill(0);
  return output;
}

/** HMAC-SHA256. An empty key is HashLen zeros (RFC 5869 section 2.2), which HMAC pads to the same block. */
async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const keyBytes = key.length === 0 ? new Uint8Array(HASH_LENGTH) : key;
  const hmacKey = await subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return new Uint8Array(await subtle.sign('HMAC', hmacKey, data));
}

/**
 * A context's key, base nonce and sequence number. Every call runs in a queue, so calls take effect
 * in the order they are made even when the caller does not wait for one before the next.
 */
class ContextState {
  #keys: ContextKeys | null;
  #sequence = 0n;
  #queue: Promise<unknown> = Promise.resolve();

  constructor(keys: ContextKeys) {
    this.#keys = keys;
  }

  /**
   * Runs `step` with the key and the nonce of the current sequence number, after every call made
   * before it; `step` says whether to move the sequence on. Rejects once the context is released.
   */
  run<T>(
    step: (key: WebCryptoKey, nonce: Uint8Array) => Promise<{ result: T; advance: boolean }>,
  ): Promise<T> {
    const done = this.#queue.then(async () => {
      if (!this.#keys) throw new TypeError('HPKE context is released');
      if (this.#sequence >= SEQUENCE_LIMIT) throw new RangeError('HPKE context: sequence used up');
      const { result, advance } = await step(this.#keys.key, this.#nonce(this.#keys.baseNonce));
      if (advance) this.#sequence++;
      return result;
    });
    this.#queue = done.catch(() => undefined);
    return done;
  }

  release(): Promise<void> {
    const done = this.#queue.then(() => {
      this.#keys?.baseNonce.fill(0);
      this.#keys = null;
    });
    this.#queue = done;
    return done;
  }

  /** base_nonce XOR I2OSP(seq, Nn). */
  #nonce(baseNonce: Uint8Array): Uint8Array {
    const nonce = new Uint8Array(baseNonce);
    let rest = this.#sequence;
    for (let index = NONCE_LENGTH - 1; index >= 0 && rest > 0n; index--, rest >>= 8n) {
      nonce[index] = (nonce[index] ?? 0) ^ Number(rest & 0xffn);
    }
    return nonce;
  }
}

class SenderContext implements HpkeSenderContext {
  readonly #state: ContextState;

  constructor(keys: ContextKeys) {
    this.#state = new ContextState(keys);
  }

  async seal(additionalData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
    const aad = copyBytes(additionalData, 'seal: additional data');
    const data = copyBytes(plaintext, 'seal: plaintext');
    return this.#state.run(async (key, iv) => ({
      result: new Uint8Array(await subtle.encrypt(gcm(iv, aad), key, data)),
      advance: true,
    }));
  }

  release(): Promise<void> {
    return this.#state.release();
  }
}

class RecipientContext implements HpkeRecipientContext {
  readonly #state: ContextState;

  constructor(keys: ContextKeys) {
    this.#state = new ContextState(keys);
  }

  async open(additionalData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array | null> {
    const aad = copyBytes(additionalData, 'open: additional data');
    const data = copyBytes(ciphertext, 'open: ciphertext');
    return this.#state.run(async (key, iv) => {
      if (data.length < TAG_LENGTH) return { result: null, advance: false };
      try {
        const plaintext = new Uint8Array(await subtle.decrypt(gcm(iv, aad), key, data));
        return { result: plaintext, advance: true };
      } catch {
        return { result: null, advance: false };
      }
    });
  }

  release(): Promise<void> {
    return this.#state.release();
  }
}

function gcm(iv: Uint8Array, additionalData: Uint8Array): AesGcmParameters {
  return { name: 'AES-GCM', iv, additionalData, tagLength: 128 };
}

/** AES-256-GCM: the ciphertext, then the 16-byte tag. */
export async function aesGcmSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  additionalData: Uint8Array,
): Promise<Uint8Array> {
  const aesKey = await importAesKey(key);
  const iv = nonceBytes(nonce);
  const data = copyBytes(plaintext, 'aesGcmSeal: plaintext');
  const aad = copyBytes(additionalData, 'aesGcmSeal: additional data');
  return new Uint8Array(await subtle.encrypt(gcm(iv, aad), aesKey, data));
}

/** Rejects unless the tag authenticates. */
export async function aesGcmOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  additionalData: Uint8Array,
): Promise<Uint8Array> {
  const aesKey = await importAesKey(key);
  const iv = nonceBytes(nonce);
  const data = copyBytes(ciphertext, 'aesGcmOpen: ciphertext');
  const aad = copyBytes(additionalData, 'aesGcmOpen: additional data');
  return new Uint8Array(await subtle.decrypt(gcm(iv, aad), aesKey, data));
}

function importAesKey(key: Uint8Array): Promise<WebCryptoKey> {
  const bytes = copyBytes(key, 'AES-GCM key');
  if (bytes.length !== KEY_LENGTH) throw new RangeError('AES-GCM key is not 32 bytes');
  return subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

function nonceBytes(nonce: Uint8Array): Uint8Array {
  const bytes = copyBytes(nonce, 'AES-GCM nonce');
  if (bytes.length !== NONCE_LENGTH) throw new RangeError('AES-GCM nonce is not 12 bytes');
  return bytes;
}
