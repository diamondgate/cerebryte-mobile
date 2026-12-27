// The app's CryptoProvider over the platform's native cryptography: CryptoKit on iOS, BoringSSL and
// the Java platform providers on Android. The adapter checks every argument against the contract's
// bounds before the native call and every answer after it. A method the native module does not
// have yet fails closed: it rejects as unsupported, or resolves false where the contract says it
// never rejects.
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

/** Where one half of a signing key is held: in secure hardware, or in the app's memory. */
export type KeyProtection = 'hardware' | 'software';

/** Where the ML-DSA-65 half and the ECDSA P-256 half of a signing key are held. */
export interface SigningKeyProtection {
  readonly mldsa: KeyProtection;
  readonly ecdsa: KeyProtection;
}

/** A composite signing key, stored natively under its id. */
export interface NativeSigningKey extends NativeHandle {
  /** The id it is stored under: 32 lowercase hex digits. */
  keyId(): Promise<string>;
  /** The 2017-byte public key. */
  publicKey(): Promise<Uint8Array>;
  protection(): Promise<SigningKeyProtection>;
  sign(message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;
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
  /** Makes a key where the platform keeps keys safest, and stores it under a fresh id. */
  generateSigningKey?(): Promise<NativeSigningKey>;
  /** The stored key under `id`; rejects where there is none or it is not the module's own. */
  loadSigningKey?(id: string): Promise<NativeSigningKey>;
  /** Removes the stored key under `id`; resolves where there is none. */
  deleteSigningKey?(id: string): Promise<void>;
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
/** A signing key's id: 16 random bytes as lowercase hex, the only form the native module makes. */
const SIGNING_KEY_ID = /^[0-9a-f]{32}$/;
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

/**
 * The provider's opaque handle to a native signing key, which holds nothing, as a
 * DecapsulationKeyHandle does.
 */
class SigningKeyHandle {
  /**
   * Only for the type checker, which then takes no other object for a handle. A method, so the
   * handle has no field: Metro's Babel refuses a declare field, and a plain one would be an own
   * property, at least where class fields are defined.
   */
  private nominal(): void {}
}

/** Only as types: nothing outside the provider can make one. */
export type { DecapsulationKeyHandle, SigningKeyHandle };

/** What the provider keeps for each signing key handle it mints. */
interface SigningKeyEntry {
  readonly chain: Chain<NativeSigningKey>;
  readonly id: string;
  readonly publicKey: Uint8Array;
  readonly protection: SigningKeyProtection;
  /** The handle's entry among the live keys of its id. */
  readonly ref: WeakRef<SigningKeyHandle>;
}

/** How mintSigningKey checks and cleans up after a native key. */
interface MintOptions {
  /** For a load: the id asked for, which the key must have. */
  readonly expectedId?: string;
  /** For a load: whether a delete of the key began after the load did. */
  readonly deletedSince?: () => boolean;
  /** For a generate: removes the stored key under the id of a key the adapter refused. */
  readonly discard?: (id: string) => Promise<void>;
}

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

/**
 * The platform's CryptoProvider, and the module's own signing key calls, which the core does not
 * make. Where the native module cannot sign, each signing call rejects as unsupported.
 */
export interface NativeCryptoProvider extends CryptoProvider<
  SigningKeyHandle,
  DecapsulationKeyHandle
> {
  /**
   * The key stored under `id`, as `signingKeyId` gives it. Rejects where none is stored, or what
   * is stored there is not a key the module wrote.
   */
  loadSigningKey(id: string): Promise<SigningKeyHandle>;

  /**
   * Removes the key stored under `id`. First releases every handle to it this provider minted, so
   * none signs again, and a load of it under way when the delete begins rejects. A load begun
   * during the delete waits for it. Resolves where none is stored.
   */
  deleteSigningKey(id: string): Promise<void>;

  /**
   * Drops the key behind `key` from memory, erasing what the platform allows; the stored key
   * stays. Every later call on the handle rejects. Idempotent. Release every handle once done
   * with it: otherwise its key stays in memory until the garbage collector takes the handle.
   */
  releaseSigningKey(key: SigningKeyHandle): Promise<void>;

  /** The id `key` is stored under: 32 lowercase hex digits. */
  signingKeyId(key: SigningKeyHandle): Promise<string>;

  /**
   * Where each half of `key` is held: `hardware` for a key that never leaves secure hardware,
   * `software` for one in the app's memory. On iOS, both halves are `hardware` on a device, in the
   * Secure Enclave, and `software` on the simulator. On Android, the ECDSA half is `hardware`, in
   * the Keystore's StrongBox or trusted execution environment, and the ML-DSA-65 half `software`,
   * as it signs in the app's memory, though its seed is stored wrapped by the Keystore.
   */
  signingKeyProtection(key: SigningKeyHandle): Promise<SigningKeyProtection>;
}

export function createNativeCryptoProvider(native: CryptoNativeModule): NativeCryptoProvider {
  // Bound to the module, as Expo's functions are its methods; undefined where it has none.
  const generateSigningKey = native.generateSigningKey?.bind(native);
  const loadSigningKey = native.loadSigningKey?.bind(native);
  const deleteSigningKey = native.deleteSigningKey?.bind(native);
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

  // Filled only where this provider mints a signing key handle.
  const signingKeys = new WeakMap<SigningKeyHandle, SigningKeyEntry>();
  // By id, each handle minted and not yet released, so a delete can release them. The references
  // are weak, so a handle the app drops is not kept here: the garbage collector takes it with its
  // native key. Release each handle all the same, so its key leaves memory when the app is done
  // with it, not whenever the collector runs.
  const liveSigningKeys = new Map<string, Set<WeakRef<SigningKeyHandle>>>();
  // By id, how many deletes have begun, and the one still running, if any. A load waits for a
  // running delete, and refuses its key if another delete begins while it loads.
  const deletesBegun = new Map<string, number>();
  const deletesRunning = new Map<string, Promise<void>>();

  const entryOf = (key: SigningKeyHandle): SigningKeyEntry => {
    const entry = signingKeys.get(key);
    if (!entry) throw new TypeError('not a signing key of this provider');
    return entry;
  };
  /** The entries of the live handles to `id`, forgetting any the collector has taken. */
  const liveEntries = (id: string): SigningKeyEntry[] => {
    const live = liveSigningKeys.get(id);
    const entries: SigningKeyEntry[] = [];
    for (const ref of live ?? []) {
      const handle = ref.deref();
      const entry = handle && signingKeys.get(handle);
      if (entry) entries.push(entry);
      else live?.delete(ref);
    }
    if (live?.size === 0) liveSigningKeys.delete(id);
    return entries;
  };
  const releaseEntry = (entry: SigningKeyEntry): Promise<void> => {
    const live = liveSigningKeys.get(entry.id);
    live?.delete(entry.ref);
    if (live?.size === 0) liveSigningKeys.delete(entry.id);
    return entry.chain.release();
  };

  /**
   * A handle to the native key `answer`, once its id, public key and protection check out, and,
   * for a load, the id is the one asked for and no delete of it began during the load. Otherwise
   * releases the native key and rejects, first discarding a generated key's stored item. Only a
   * key whose id itself is refused leaves its item, as nothing then says which item it is.
   */
  const mintSigningKey = async (
    answer: unknown,
    method: string,
    { expectedId, deletedSince, discard }: MintOptions = {},
  ): Promise<SigningKeyHandle> => {
    const chain = new Chain(
      checkedHandle<NativeSigningKey>(answer, ['keyId', 'publicKey', 'protection', 'sign'], method),
      'The signing key',
    );
    let id: string | undefined;
    try {
      const fields = await chain.run(async (key) => {
        id = checkedNativeId(await key.keyId(), method);
        return {
          id,
          publicKey: checkedBytes(await key.publicKey(), SIGNING_PUBLIC_KEY_LENGTH, 'publicKey'),
          protection: checkedProtection(await key.protection(), method),
        };
      });
      if (expectedId !== undefined && fields.id !== expectedId) {
        throw new TypeError(`${method}: the native module returned another key`);
      }
      if (deletedSince?.()) throw new Error(`${method}: the key was deleted while it loaded`);
      const handle = new SigningKeyHandle();
      const ref = new WeakRef(handle);
      signingKeys.set(handle, { ...fields, chain, ref });
      liveEntries(fields.id);
      liveSigningKeys.set(fields.id, (liveSigningKeys.get(fields.id) ?? new Set()).add(ref));
      return handle;
    } catch (error) {
      await chain.release().catch(() => undefined);
      if (id !== undefined && discard) await discard(id).catch(() => undefined);
      throw error;
    }
  };

  // The calls on a handle exist where the native module mints one. Each runs on the handle's
  // chain, so it rejects once the key is released.
  const onSigningKey = <Result>(
    method: string,
    call: (entry: SigningKeyEntry) => Promise<Result>,
  ): ((key: SigningKeyHandle) => Promise<Result>) =>
    generateSigningKey
      ? async (key) => {
          const entry = entryOf(key);
          return entry.chain.run(() => call(entry));
        }
      : unsupported(method);

  return {
    // The core reads any of these rejections as it does any provider rejection.
    generateSigningKey: generateSigningKey
      ? async () =>
          mintSigningKey(await generateSigningKey(), 'generateSigningKey', {
            // Best effort: the key was stored before the adapter refused it.
            ...(deleteSigningKey && { discard: deleteSigningKey }),
          })
      : unsupported('generateSigningKey'),

    signingPublicKey: onSigningKey('signingPublicKey', async ({ publicKey }) => publicKey.slice()),

    sign: generateSigningKey
      ? async (key, message, context) => {
          const entry = entryOf(key);
          const msg = copyBytes(message, 'sign: message');
          const ctx = copyBytes(context, 'sign: context');
          if (ctx.length > MAX_CONTEXT_LENGTH) {
            throw new RangeError('sign: the context is over 255 bytes');
          }
          return entry.chain.run(async (native) => checkedSignature(await native.sign(msg, ctx)));
        }
      : unsupported('sign'),

    loadSigningKey: loadSigningKey
      ? async (id) => {
          const checked = checkedId(id, 'loadSigningKey: id');
          // A delete already running may remove what this would load.
          for (let running; (running = deletesRunning.get(checked));) await running;
          const begun = deletesBegun.get(checked) ?? 0;
          return mintSigningKey(await loadSigningKey(checked), 'loadSigningKey', {
            expectedId: checked,
            deletedSince: () => (deletesBegun.get(checked) ?? 0) !== begun,
          });
        }
      : unsupported('loadSigningKey'),

    deleteSigningKey: deleteSigningKey
      ? async (id) => {
          const checked = checkedId(id, 'deleteSigningKey: id');
          deletesBegun.set(checked, (deletesBegun.get(checked) ?? 0) + 1);
          const deletion = (async () => {
            // A handle whose native release rejects is released all the same.
            const releases = liveEntries(checked).map((entry) => releaseEntry(entry));
            await Promise.all(releases.map((release) => release.catch(() => undefined)));
            await deleteSigningKey(checked);
          })();
          const running = deletion.catch(() => undefined);
          deletesRunning.set(checked, running);
          void running.then(() => {
            if (deletesRunning.get(checked) === running) deletesRunning.delete(checked);
          });
          await deletion;
        }
      : unsupported('deleteSigningKey'),

    releaseSigningKey: generateSigningKey
      ? async (key) => releaseEntry(entryOf(key))
      : unsupported('releaseSigningKey'),

    signingKeyId: onSigningKey('signingKeyId', async ({ id }) => id),

    signingKeyProtection: onSigningKey('signingKeyProtection', async ({ protection }) => ({
      ...protection,
    })),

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

/** `id`, unless it is not a string of 32 lowercase hex digits. */
function checkedId(id: unknown, name: string): string {
  if (typeof id !== 'string') throw new TypeError(`${name} is not a string`);
  if (!SIGNING_KEY_ID.test(id)) throw new RangeError(`${name} is not 32 lowercase hex digits`);
  return id;
}

/** The native key's id, refused unless it is a string of 32 lowercase hex digits. */
function checkedNativeId(answer: unknown, method: string): string {
  if (typeof answer !== 'string' || !SIGNING_KEY_ID.test(answer)) {
    throw new TypeError(`${method}: the native module did not return a key id`);
  }
  return answer;
}

/** The native signature, refused unless it is the ML-DSA-65 half and a DER ECDSA half long. */
function checkedSignature(answer: unknown): Uint8Array {
  const ecdsaLength = answer instanceof Uint8Array ? answer.length - MLDSA_SIGNATURE_LENGTH : -1;
  if (ecdsaLength < MIN_ECDSA_SIGNATURE_LENGTH || ecdsaLength > MAX_ECDSA_SIGNATURE_LENGTH) {
    throw new TypeError('sign: the native module did not return a composite signature');
  }
  return answer as Uint8Array;
}

/** A copy of the native protection report, refused unless it is exactly `{ mldsa, ecdsa }`. */
function checkedProtection(answer: unknown, method: string): SigningKeyProtection {
  const report = answer as Record<string, unknown> | null;
  const isLevel = (value: unknown) => value === 'hardware' || value === 'software';
  const isReport =
    typeof report === 'object' &&
    report !== null &&
    Object.keys(report).sort().join() === 'ecdsa,mldsa' &&
    isLevel(report.mldsa) &&
    isLevel(report.ecdsa);
  if (!isReport) throw new TypeError(`${method}: the native module did not report a protection`);
  return { mldsa: report.mldsa as KeyProtection, ecdsa: report.ecdsa as KeyProtection };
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
