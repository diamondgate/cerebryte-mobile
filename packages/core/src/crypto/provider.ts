/**
 * The cryptography the core needs, supplied by each platform. Private keys stay inside the provider:
 * the core only passes their opaque handles back, so a key can live in secure hardware. Apart from
 * `verify`, which only resolves, a method rejects when an argument breaks its stated bounds.
 *
 * @typeParam SigningKey - the provider's handle to a composite signing key.
 * @typeParam DecapsulationKey - the provider's handle to an X-Wing private key.
 */
export interface CryptoProvider<SigningKey, DecapsulationKey> {
  /**
   * Signs `message` bound to `context` (at most 255 bytes) with RFC 10073
   * MLDSA65-ECDSA-P256-SHA512. Returns the 3309-byte ML-DSA-65 signature followed by the DER
   * ECDSA-P256 signature, whose length varies. Signing is hedged, so two signatures of the same
   * message differ.
   */
  sign(key: SigningKey, message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;

  /**
   * Verifies an RFC 10073 MLDSA65-ECDSA-P256-SHA512 signature. Resolves true only if both halves
   * verify. Never rejects: resolves false for a failed check and for any malformed input.
   *
   * - `publicKey` is 2017 bytes: the 1952-byte ML-DSA-65 key, then the 65-byte uncompressed P-256
   *   point (0x04, x, y), which must lie on the curve.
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

  /** SHA-256 of `data`: 32 bytes. */
  sha256(data: Uint8Array): Promise<Uint8Array>;

  /** SHA-512 of `data`: 64 bytes. */
  sha512(data: Uint8Array): Promise<Uint8Array>;

  /**
   * Generates a fresh X-Wing key from the platform's secure random source. Every key the app holds
   * comes from here.
   */
  generateDecapsulationKey(): Promise<DecapsulationKeyPair<DecapsulationKey>>;

  /**
   * The X-Wing key whose private key is the 32-byte `seed`, X-Wing's own private key encoding (not
   * HPKE DeriveKeyPair input). For the engine's test vectors only: production keys are generated,
   * never derived from a seed taken from app data.
   */
  decapsulationKeyFromSeed(seed: Uint8Array): Promise<DecapsulationKeyPair<DecapsulationKey>>;

  /**
   * X-Wing (HPKE KEM 0x647a) encapsulation to a 1216-byte public key. The encapsulation is 1120
   * bytes and the shared secret 32.
   */
  encapsulate(publicKey: Uint8Array): Promise<Encapsulation>;

  /** Recovers the 32-byte shared secret from a 1120-byte X-Wing encapsulation. */
  decapsulate(key: DecapsulationKey, encapsulation: Uint8Array): Promise<Uint8Array>;

  /**
   * HKDF-SHA256 Extract (RFC 5869 section 2.2): the 32-byte pseudorandom key from `salt` and
   * `inputKeyMaterial`, either of any length. An empty salt stands for 32 zero bytes, as RFC 5869
   * says. Unlabelled: the core builds HPKE's labelled inputs (RFC 9180 section 4).
   */
  hkdfExtract(salt: Uint8Array, inputKeyMaterial: Uint8Array): Promise<Uint8Array>;

  /**
   * HKDF-SHA256 Expand (RFC 5869 section 2.3): `length` bytes from the 32-byte `pseudorandomKey`
   * that `hkdfExtract` returned and `info` of any length. `length` is an integer from 1 to 8160
   * (255 times the 32-byte hash length).
   */
  hkdfExpand(pseudorandomKey: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array>;

  /**
   * AES-256-GCM with a 32-byte key and a 12-byte nonce that must never repeat under that key.
   * Returns the ciphertext followed by the 16-byte tag.
   */
  seal(
    key: Uint8Array,
    nonce: Uint8Array,
    plaintext: Uint8Array,
    additionalData: Uint8Array,
  ): Promise<Uint8Array>;

  /** Reverses `seal`. Rejects if the tag does not authenticate. */
  open(
    key: Uint8Array,
    nonce: Uint8Array,
    ciphertext: Uint8Array,
    additionalData: Uint8Array,
  ): Promise<Uint8Array>;

  /** `length` cryptographically secure random bytes. */
  randomBytes(length: number): Promise<Uint8Array>;
}

export interface DecapsulationKeyPair<DecapsulationKey> {
  /** The provider's opaque handle; the private key never leaves the provider through it. */
  readonly privateKey: DecapsulationKey;
  /** The 1216-byte X-Wing public key. */
  readonly publicKey: Uint8Array;
}

export interface Encapsulation {
  /** 1120 bytes, sent to the holder of the private key. */
  readonly encapsulation: Uint8Array;
  /** 32 bytes, never sent. */
  readonly sharedSecret: Uint8Array;
}
