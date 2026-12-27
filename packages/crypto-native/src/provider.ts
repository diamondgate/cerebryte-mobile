// The app's CryptoProvider over the platform's native cryptography: CryptoKit on iOS, the Java
// platform providers on Android. The adapter checks every argument against the contract's bounds
// before the native call and every answer after it. A method the native module does not have yet
// fails closed: it rejects as unsupported, or resolves false where the contract says it never
// rejects. Android so far has only the hashes and random bytes, and neither platform signs yet.
// This file imports nothing from Expo, so it is tested against a fake native module.
import { copyBytes, MAX_RANDOM_BYTES } from '@cerebryte-mobile/core';
import type {
  CryptoProvider,
  HpkeRecipientContext,
  HpkeSenderContext,
} from '@cerebryte-mobile/core';

/**
 * A handle the native module mints: an Expo shared object with no JavaScript constructor, whose
 * key or context stays native.
 */
export interface NativeHandle {
  /** Drops the native key or context, so every later native call on it rejects. Idempotent. */
  releaseAsync(): Promise<void>;
  /** Expo's: detaches the JavaScript object from the native one. */
  release(): void;
}

/** An X-Wing private key. */
export interface NativeDecapsulationKey extends NativeHandle {
  /** The 1216-byte public key. */
  publicKey(): Promise<Uint8Array>;
}

/** An HPKE sending context. */
export interface NativeHpkeSender extends NativeHandle {
  /** The 1120-byte encapsulation. */
  encapsulation(): Promise<Uint8Array>;
  seal(additionalData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;
}

/** An HPKE receiving context. */
export interface NativeHpkeRecipient extends NativeHandle {
  /** Null, having left the context as it was, for a ciphertext that does not open. */
  open(additionalData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array | null>;
}

/**
 * The calls the adapter makes on the native module. The optional ones are absent where the
 * platform does not implement them yet.
 */
export interface CryptoNativeModule {
  sha256(data: Uint8Array): Promise<Uint8Array>;
  sha512(data: Uint8Array): Promise<Uint8Array>;
  /** Rejects a length that is not a whole number from 0 to 65536. */
  randomBytes(length: number): Promise<Uint8Array>;
  /**
   * Milliseconds from any origin on a monotonic clock that keeps counting while the device
   * sleeps.
   */
  elapsedMilliseconds(): number;
  checkPublicKey?(publicKey: Uint8Array): Promise<boolean>;
  verify?(
    publicKey: Uint8Array,
    signature: Uint8Array,
    message: Uint8Array,
    context: Uint8Array,
  ): Promise<boolean>;
  checkEncapsulationKey?(publicKey: Uint8Array): Promise<boolean>;
  generateDecapsulationKey?(): Promise<NativeDecapsulationKey>;
  setupSender?(recipientPublicKey: Uint8Array, info: Uint8Array): Promise<NativeHpkeSender>;
  setupRecipient?(
    key: NativeDecapsulationKey,
    encapsulation: Uint8Array,
    info: Uint8Array,
  ): Promise<NativeHpkeRecipient>;
  aesGcmSeal?(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    additionalData: Uint8Array,
  ): Promise<Uint8Array>;
  aesGcmOpen?(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    additionalData: Uint8Array,
  ): Promise<Uint8Array>;
}

/**
 * The most bytes the adapter asks of the native module in one call, the limit WebCrypto's
 * getRandomValues sets. The native module refuses more, so a bad length cannot exhaust memory.
 */
const NATIVE_RANDOM_CHUNK = 65_536;

const SHA256_LENGTH = 32;
const SHA512_LENGTH = 64;
/** The 1952-byte ML-DSA-65 key, then the 65-byte uncompressed P-256 point. */
const SIGNING_PUBLIC_KEY_LENGTH = 2017;
const MLDSA_SIGNATURE_LENGTH = 3309;
/** The shortest and longest DER ECDSA-P256 signatures. */
const MIN_ECDSA_SIGNATURE_LENGTH = 8;
const MAX_ECDSA_SIGNATURE_LENGTH = 72;
const MAX_CONTEXT_LENGTH = 255;
const XWING_PUBLIC_KEY_LENGTH = 1216;
const ENCAPSULATION_LENGTH = 1120;
const AES_KEY_LENGTH = 32;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/** The rejection of a method the native module does not implement yet. */
export class UnsupportedError extends Error {
  override readonly name = 'UnsupportedError';
  readonly code = 'unsupported';

  constructor(method: string) {
    super(`${method} is unsupported: the native crypto provider does not implement it`);
  }
}

/**
 * A native handle behind a promise chain: its calls run one at a time, in the order they are
 * made, and none runs after release. The native lock is the backstop.
 */
class Chain<Native extends NativeHandle> {
  #native: Native | null;
  #queue: Promise<unknown> = Promise.resolve();
  readonly #name: string;

  constructor(native: Native, name: string) {
    this.#native = native;
    this.#name = name;
  }

  /** Runs `step` with the native handle once every earlier call is done; rejects once released. */
  run<Result>(step: (native: Native) => Promise<Result>): Promise<Result> {
    const done = this.#queue.then(() => {
      if (!this.#native) throw new TypeError(`${this.#name} is released`);
      return step(this.#native);
    });
    this.#queue = done.catch(() => undefined);
    return done;
  }

  /**
   * Runs a native `call` that commits, such as a seal or open that moves the sequence, then
   * `check`s its answer. A refused answer is a native fault: the context has moved past a message
   * the caller never gets, so the handle is released before any later call runs, and each of
   * those rejects as released rather than running out of step.
   */
  runCommitted<Answer, Result>(
    call: (native: Native) => Promise<Answer>,
    check: (answer: Answer) => Result,
  ): Promise<Result> {
    return this.run(async (native) => {
      const answer = await call(native);
      try {
        return check(answer);
      } catch (error) {
        await this.#drop(native).catch(() => undefined);
        throw error;
      }
    });
  }

  /**
   * Once every earlier call is done: marks the handle released, has the native module drop the
   * key or context, then detaches the JavaScript object. Idempotent.
   */
  release(): Promise<void> {
    const done = this.#queue.then(async () => {
      if (this.#native) await this.#drop(this.#native);
    });
    this.#queue = done.catch(() => undefined);
    return done;
  }

  async #drop(native: Native): Promise<void> {
    this.#native = null;
    try {
      await native.releaseAsync();
    } finally {
      native.release();
    }
  }
}

/**
 * The provider's opaque handle to a native X-Wing key. It holds nothing: the provider that minted
 * it keeps its chain, so a handle made any other way, or by another provider, has none.
 */
class DecapsulationKeyHandle {
  /**
   * Only for the type checker, which then takes no other object for a handle. A method, so the
   * handle has no field: Metro's Babel refuses a declare field, and a plain one would be an own
   * property, at least where class fields are defined.
   */
  private nominal(): void {}
}

/** Only as a type: nothing outside the provider can make one. */
export type { DecapsulationKeyHandle };

class SenderContext implements HpkeSenderContext {
  readonly #chain: Chain<NativeHpkeSender>;

  constructor(chain: Chain<NativeHpkeSender>) {
    this.#chain = chain;
  }

  async seal(additionalData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
    const aad = copyBytes(additionalData, 'seal: additional data');
    const data = copyBytes(plaintext, 'seal: plaintext');
    return this.#chain.runCommitted(
      (native) => native.seal(aad, data),
      (sealed) => checkedBytes(sealed, data.length + TAG_LENGTH, 'seal'),
    );
  }

  release(): Promise<void> {
    return this.#chain.release();
  }
}

class RecipientContext implements HpkeRecipientContext {
  readonly #chain: Chain<NativeHpkeRecipient>;

  constructor(chain: Chain<NativeHpkeRecipient>) {
    this.#chain = chain;
  }

  /**
   * The native module answers null, having left the context as it was, for a ciphertext that
   * does not open, and rejects only once the context is released, before it would move.
   */
  async open(additionalData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array | null> {
    const aad = copyBytes(additionalData, 'open: additional data');
    const data = copyBytes(ciphertext, 'open: ciphertext');
    return this.#chain.runCommitted(
      (native) => native.open(aad, data),
      (plaintext) =>
        plaintext === null ? null : checkedBytes(plaintext, data.length - TAG_LENGTH, 'open'),
    );
  }

  release(): Promise<void> {
    return this.#chain.release();
  }
}

/** The provider has no signing key handles yet: every method that would mint or take one rejects. */
export type NativeCryptoProvider = CryptoProvider<never, DecapsulationKeyHandle>;

export function createNativeCryptoProvider(native: CryptoNativeModule): NativeCryptoProvider {
  // Bound to the module, as Expo's functions are its methods; undefined where it has none.
  const checkPublicKey = native.checkPublicKey?.bind(native);
  const verify = native.verify?.bind(native);
  const checkEncapsulationKey = native.checkEncapsulationKey?.bind(native);
  const generateDecapsulationKey = native.generateDecapsulationKey?.bind(native);
  const setupSender = native.setupSender?.bind(native);
  const setupRecipient = native.setupRecipient?.bind(native);
  const aesGcmSeal = native.aesGcmSeal?.bind(native);
  const aesGcmOpen = native.aesGcmOpen?.bind(native);

  // Filled only where this provider mints a key handle.
  const keyChains = new WeakMap<DecapsulationKeyHandle, Chain<NativeDecapsulationKey>>();
  const chainOf = (key: DecapsulationKeyHandle): Chain<NativeDecapsulationKey> => {
    const chain = keyChains.get(key);
    if (!chain) throw new TypeError('not a decapsulation key of this provider');
    return chain;
  };

  return {
    // Signing is not native yet. The core reads these rejections as it does any provider
    // rejection.
    generateSigningKey: unsupported('generateSigningKey'),
    signingPublicKey: unsupported('signingPublicKey'),
    sign: unsupported('sign'),

    checkPublicKey: checkPublicKey
      ? (publicKey) =>
          neverRejects(async () => {
            const key = copyBytes(publicKey, 'checkPublicKey: public key');
            return key.length === SIGNING_PUBLIC_KEY_LENGTH && (await checkPublicKey(key));
          })
      : refuse,

    verify: verify
      ? (publicKey, signature, message, context) =>
          neverRejects(async () => {
            const key = copyBytes(publicKey, 'verify: public key');
            const sig = copyBytes(signature, 'verify: signature');
            const msg = copyBytes(message, 'verify: message');
            const ctx = copyBytes(context, 'verify: context');
            const ecdsaLength = sig.length - MLDSA_SIGNATURE_LENGTH;
            return (
              key.length === SIGNING_PUBLIC_KEY_LENGTH &&
              ecdsaLength >= MIN_ECDSA_SIGNATURE_LENGTH &&
              ecdsaLength <= MAX_ECDSA_SIGNATURE_LENGTH &&
              ctx.length <= MAX_CONTEXT_LENGTH &&
              (await verify(key, sig, msg, ctx))
            );
          })
      : refuse,

    checkEncapsulationKey: checkEncapsulationKey
      ? (publicKey) =>
          neverRejects(async () => {
            const key = copyBytes(publicKey, 'checkEncapsulationKey: public key');
            return key.length === XWING_PUBLIC_KEY_LENGTH && (await checkEncapsulationKey(key));
          })
      : refuse,

    generateDecapsulationKey: generateDecapsulationKey
      ? async () => {
          const native = checkedHandle<NativeDecapsulationKey>(
            await generateDecapsulationKey(),
            ['publicKey'],
            'generateDecapsulationKey',
          );
          const chain = new Chain(native, 'The X-Wing key');
          try {
            const publicKey = await chain.run(async (key) =>
              checkedBytes(await key.publicKey(), XWING_PUBLIC_KEY_LENGTH, 'publicKey'),
            );
            const privateKey = new DecapsulationKeyHandle();
            keyChains.set(privateKey, chain);
            return { privateKey, publicKey };
          } catch (error) {
            await chain.release().catch(() => undefined);
            throw error;
          }
        }
      : unsupported('generateDecapsulationKey'),

    // Where there is no X-Wing key, there is nothing to release.
    releaseDecapsulationKey: generateDecapsulationKey
      ? async (key) => chainOf(key).release()
      : unsupported('releaseDecapsulationKey'),

    setupSender: setupSender
      ? async (recipientPublicKey, info) => {
          const key = copyBytes(recipientPublicKey, 'setupSender: recipient public key');
          const infoBytes = copyBytes(info, 'setupSender: info');
          if (key.length !== XWING_PUBLIC_KEY_LENGTH) {
            throw new RangeError('setupSender: the recipient public key is not 1216 bytes');
          }
          const chain = new Chain(
            checkedHandle<NativeHpkeSender>(
              await setupSender(key, infoBytes),
              ['encapsulation', 'seal'],
              'setupSender',
            ),
            'The HPKE context',
          );
          try {
            const encapsulation = await chain.run(async (sender) =>
              checkedBytes(await sender.encapsulation(), ENCAPSULATION_LENGTH, 'encapsulation'),
            );
            return { encapsulation, context: new SenderContext(chain) };
          } catch (error) {
            await chain.release().catch(() => undefined);
            throw error;
          }
        }
      : unsupported('setupSender'),

    setupRecipient: setupRecipient
      ? async (key, encapsulation, info) => {
          const chain = chainOf(key);
          const bytes = copyBytes(encapsulation, 'setupRecipient: encapsulation');
          const infoBytes = copyBytes(info, 'setupRecipient: info');
          if (bytes.length !== ENCAPSULATION_LENGTH) {
            throw new RangeError('setupRecipient: the encapsulation is not 1120 bytes');
          }
          // On the key's chain, so a release of the key waits for it.
          const recipient = await chain.run(async (native) =>
            checkedHandle<NativeHpkeRecipient>(
              await setupRecipient(native, bytes, infoBytes),
              ['open'],
              'setupRecipient',
            ),
          );
          return new RecipientContext(new Chain(recipient, 'The HPKE context'));
        }
      : unsupported('setupRecipient'),

    async sha256(data) {
      const digest = await native.sha256(copyBytes(data, 'sha256: data'));
      return checkedBytes(digest, SHA256_LENGTH, 'sha256');
    },

    async sha512(data) {
      const digest = await native.sha512(copyBytes(data, 'sha512: data'));
      return checkedBytes(digest, SHA512_LENGTH, 'sha512');
    },

    aesGcmSeal: aesGcmSeal
      ? async (key, nonce, plaintext, additionalData) => {
          const [keyBytes, nonceBytes] = aesParameters('aesGcmSeal', key, nonce);
          const data = copyBytes(plaintext, 'aesGcmSeal: plaintext');
          const aad = copyBytes(additionalData, 'aesGcmSeal: additional data');
          const sealed = await aesGcmSeal(keyBytes, nonceBytes, data, aad);
          return checkedBytes(sealed, data.length + TAG_LENGTH, 'aesGcmSeal');
        }
      : unsupported('aesGcmSeal'),

    aesGcmOpen: aesGcmOpen
      ? async (key, nonce, ciphertext, additionalData) => {
          const [keyBytes, nonceBytes] = aesParameters('aesGcmOpen', key, nonce);
          const data = copyBytes(ciphertext, 'aesGcmOpen: ciphertext');
          const aad = copyBytes(additionalData, 'aesGcmOpen: additional data');
          if (data.length < TAG_LENGTH) {
            throw new RangeError('aesGcmOpen: the ciphertext is shorter than the tag');
          }
          const plaintext = await aesGcmOpen(keyBytes, nonceBytes, data, aad);
          return checkedBytes(plaintext, data.length - TAG_LENGTH, 'aesGcmOpen');
        }
      : unsupported('aesGcmOpen'),

    async randomBytes(length) {
      if (!Number.isSafeInteger(length) || length < 0) {
        throw new RangeError('randomBytes: length is not a non-negative integer');
      }
      if (length > MAX_RANDOM_BYTES) {
        throw new RangeError(`randomBytes: length is over ${MAX_RANDOM_BYTES}`);
      }
      const bytes = new Uint8Array(length);
      for (let offset = 0; offset < length; offset += NATIVE_RANDOM_CHUNK) {
        const size = Math.min(NATIVE_RANDOM_CHUNK, length - offset);
        bytes.set(checkedBytes(await native.randomBytes(size), size, 'randomBytes'), offset);
      }
      return bytes;
    },
  };
}

function unsupported(method: string): () => Promise<never> {
  return async () => {
    throw new UnsupportedError(method);
  };
}

/** Where the native module has no such check: no key passes and no signature verifies. */
async function refuse(): Promise<boolean> {
  return false;
}

/** True only for the native module's own true; false for anything else, a rejection included. */
async function neverRejects(check: () => Promise<boolean>): Promise<boolean> {
  try {
    return (await check()) === true;
  } catch {
    return false;
  }
}

/** Copies of an AES-256-GCM key and nonce; a RangeError unless they are 32 and 12 bytes. */
function aesParameters(
  method: string,
  key: Uint8Array,
  nonce: Uint8Array,
): [Uint8Array, Uint8Array] {
  const keyBytes = copyBytes(key, `${method}: key`);
  const nonceBytes = copyBytes(nonce, `${method}: nonce`);
  if (keyBytes.length !== AES_KEY_LENGTH) {
    throw new RangeError(`${method}: the key is not 32 bytes`);
  }
  if (nonceBytes.length !== NONCE_LENGTH) {
    throw new RangeError(`${method}: the nonce is not 12 bytes`);
  }
  return [keyBytes, nonceBytes];
}

/** The native answer, refused unless it is a Uint8Array of the length the method promises. */
function checkedBytes(answer: unknown, length: number, method: string): Uint8Array {
  if (!(answer instanceof Uint8Array) || answer.length !== length) {
    throw new TypeError(`${method}: the native module did not return ${length} bytes`);
  }
  return answer;
}

/** The native answer, refused unless it is an object with the handle's methods. */
function checkedHandle<Handle extends NativeHandle>(
  answer: unknown,
  methods: readonly string[],
  method: string,
): Handle {
  const handle = answer as Record<string, unknown> | null;
  const isHandle =
    typeof handle === 'object' &&
    handle !== null &&
    ['releaseAsync', 'release', ...methods].every((name) => typeof handle[name] === 'function');
  if (!isHandle) throw new TypeError(`${method}: the native module did not return a handle`);
  return answer as Handle;
}
