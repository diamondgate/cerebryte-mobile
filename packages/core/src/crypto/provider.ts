/** The most bytes one `randomBytes` call returns: 1 MiB. */
export const MAX_RANDOM_BYTES = 1_048_576;

/**
 * The cryptography the core needs, supplied by each platform. No cryptography is first-party: HPKE,
 * X-Wing, the composite signatures, AES-GCM and the hashes come from the platform's library, and the
 * core only frames bytes, pads, binds and keeps counters. Private keys stay inside the provider: the
 * core only passes their opaque handles back, so a key can live in secure hardware. Apart from
 * `verify` and the checks, which only resolve, a method rejects when an argument breaks its stated
 * bounds.
 *
 * @typeParam SigningKey - the provider's handle to a composite signing key.
 * @typeParam DecapsulationKey - the provider's handle to an X-Wing private key.
 */
export interface CryptoProvider<SigningKey, DecapsulationKey> {
  /**
   * Generates a fresh MLDSA65-ECDSA-P256-SHA512 signing key, held where the platform keeps keys
   * safest.
   */
  generateSigningKey(): Promise<SigningKey>;

  /** The 2017-byte public key of `key`, in the form `verify` takes. */
  signingPublicKey(key: SigningKey): Promise<Uint8Array>;

  /**
   * Signs `message` bound to `context` (at most 255 bytes) with RFC 10073
   * MLDSA65-ECDSA-P256-SHA512. Returns the 3309-byte ML-DSA-65 signature followed by the DER
   * ECDSA-P256 signature, whose length varies. Signing is hedged, so two signatures of the same
   * message differ.
   */
  sign(key: SigningKey, message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;

  /**
   * Whether `publicKey` is a composite public key `verify` accepts: 2017 bytes, the 1952-byte
   * ML-DSA-65 key, then the 65-byte uncompressed P-256 point (0x04, x, y) with x and y below the
   * field prime p and on the curve, that re-encodes to exactly these bytes. Never rejects.
   */
  checkPublicKey(publicKey: Uint8Array): Promise<boolean>;

  /**
   * Verifies an RFC 10073 MLDSA65-ECDSA-P256-SHA512 signature. Resolves true only if both halves
   * verify. Never rejects: resolves false for a failed check and for any malformed input.
   *
   * - `publicKey` passes `checkPublicKey`.
   * - `signature` is the 3309-byte ML-DSA-65 signature, then the DER ECDSA-P256 signature (8 to 72
   *   bytes) with r and s in 1 to n - 1. The DER must re-encode to exactly the bytes received:
   *   strict DER, minimal integers, nothing after the sequence.
   * - `context` is at most 255 bytes.
   *
   * A high-S ECDSA half is valid: low-S is deliberately not enforced. Signatures are therefore
   * malleable, so their bytes must never serve as an identifier.
   */
  verify(
    publicKey: Uint8Array,
    signature: Uint8Array,
    message: Uint8Array,
    context: Uint8Array,
  ): Promise<boolean>;

  /**
   * Generates a fresh X-Wing key from the platform's secure random source. Every X-Wing key the app
   * holds comes from here.
   */
  generateDecapsulationKey(): Promise<DecapsulationKeyPair<DecapsulationKey>>;

  /**
   * Drops the private key behind `key` and erases what the platform allows of it, so nothing sets
   * up a recipient or decapsulates with it again: those calls reject. A platform library, such as
   * CryptoKit, may give no way to zero its key memory, and frees it once the key is dropped. The
   * core releases each key once it has no further use for it, for forward secrecy. Idempotent:
   * releasing a released key resolves.
   */
  releaseDecapsulationKey(key: DecapsulationKey): Promise<void>;

  /**
   * Whether `publicKey` is an X-Wing public key HPKE will encapsulate to: 1216 bytes, an ML-KEM-768
   * part that passes the encapsulation key check of FIPS 203 section 7.2 (every coefficient below
   * q), and an X25519 part that is not a low-order point, so a Diffie-Hellman with it does not give
   * the all-zero output. Never rejects.
   */
  checkEncapsulationKey(publicKey: Uint8Array): Promise<boolean>;

  /**
   * Sets up an HPKE (RFC 9180) base-mode sender to `recipientPublicKey` under `info`, with the suite
   * fixed to X-Wing (KEM 0x647a), HKDF-SHA256 and AES-256-GCM. Rejects unless `recipientPublicKey`
   * is a key HPKE will encapsulate to (`checkEncapsulationKey`). The core reads any rejection, a
   * library fault included, as `sealing_failed`, in a sealed box and in a session handshake alike.
   */
  setupSender(recipientPublicKey: Uint8Array, info: Uint8Array): Promise<HpkeSender>;

  /**
   * Sets up the HPKE recipient for `encapsulation` under `info`, in the suite of `setupSender`.
   * Rejects an encapsulation that is not 1120 bytes or whose X25519 part gives an all-zero shared
   * secret. Any other encapsulation of the right length sets up a context, because ML-KEM rejects
   * implicitly: if it was not made for this key, nothing opens in that context. The core reads any
   * rejection, a library fault included, as `invalid_encapsulation` in a session handshake and as
   * `payload_unseal_failed` in a sealed box.
   */
  setupRecipient(
    key: DecapsulationKey,
    encapsulation: Uint8Array,
    info: Uint8Array,
  ): Promise<HpkeRecipientContext>;

  /** SHA-256 of `data`: 32 bytes. */
  sha256(data: Uint8Array): Promise<Uint8Array>;

  /** SHA-512 of `data`: 64 bytes. */
  sha512(data: Uint8Array): Promise<Uint8Array>;

  /**
   * AES-256-GCM with a 32-byte key and a 12-byte nonce that must never repeat under that key.
   * Returns the ciphertext followed by the 16-byte tag.
   */
  aesGcmSeal(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    additionalData: Uint8Array,
  ): Promise<Uint8Array>;

  /** Reverses `aesGcmSeal`. Rejects if the tag does not authenticate. */
  aesGcmOpen(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    additionalData: Uint8Array,
  ): Promise<Uint8Array>;

  /**
   * `length` cryptographically secure random bytes, for a whole `length` from 0 to
   * MAX_RANDOM_BYTES (1 MiB). Rejects any other length.
   */
  randomBytes(length: number): Promise<Uint8Array>;
}

/**
 * The provider's test-only extension, for the engine's X-Wing vectors and for vectors that give
 * private keys as seeds. Only a test provider implements it; the app's native provider need not.
 */
export interface VectorCryptoProvider<SigningKey, DecapsulationKey> extends CryptoProvider<
  SigningKey,
  DecapsulationKey
> {
  /**
   * The X-Wing key whose private key is the 32-byte `seed`, X-Wing's own private key encoding (not
   * HPKE DeriveKeyPair input). Production keys are generated, never derived from a seed.
   */
  decapsulationKeyFromSeed(seed: Uint8Array): Promise<DecapsulationKeyPair<DecapsulationKey>>;

  /** X-Wing's own Decapsulate: the 32-byte shared secret for a 1120-byte `encapsulation`. */
  decapsulate(key: DecapsulationKey, encapsulation: Uint8Array): Promise<Uint8Array>;
}

export interface DecapsulationKeyPair<DecapsulationKey> {
  /** The provider's opaque handle; the private key never leaves the provider through it. */
  readonly privateKey: DecapsulationKey;
  /** The 1216-byte X-Wing public key. */
  readonly publicKey: Uint8Array;
}

export interface HpkeSender {
  /** The 1120-byte encapsulation, sent to the recipient. */
  readonly encapsulation: Uint8Array;
  readonly context: HpkeSenderContext;
}

/**
 * An HPKE sending context. It is an opaque handle: it keeps its own key and sequence number, which
 * starts at 0. Calls on one context take effect in the order they are made.
 */
export interface HpkeSenderContext {
  /**
   * Seals `plaintext` at the context's sequence number, then moves it on by one. Returns the
   * ciphertext followed by the 16-byte tag. Rejects, sealing nothing, once the sequence is used up.
   */
  seal(additionalData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;

  /**
   * Drops the context's keys and erases what the platform allows of them, for forward secrecy:
   * every later `seal` rejects. Idempotent, and in order with the context's other calls.
   */
  release(): Promise<void>;
}

/**
 * An HPKE receiving context. It is an opaque handle: it keeps its own key and sequence number, which
 * starts at 0. Calls on one context take effect in the order they are made.
 */
export interface HpkeRecipientContext {
  /**
   * Opens `ciphertext` sealed at the context's sequence number. Only a ciphertext that opens moves the
   * sequence on, by one. Anything else, such as a wrong tag, a ciphertext shorter than the tag or
   * one sealed at another sequence number, resolves null and leaves the context as it was.
   *
   * So it resolves in one of two ways: the plaintext, having moved the sequence on, or null, having
   * left the context as it was. It must never reject after moving the sequence. The session channel
   * reads a rejection as `frame_unseal_failed` and changes nothing, so a context that had moved
   * would fall out of step with the frame counter and open nothing more.
   */
  open(additionalData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array | null>;

  /**
   * Drops the context's keys and erases what the platform allows of them, for forward secrecy:
   * every later `open` rejects. Idempotent, and in order with the context's other calls.
   */
  release(): Promise<void>;
}
