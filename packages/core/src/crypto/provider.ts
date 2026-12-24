/**
 * The cryptography the core needs, supplied by each platform. Private keys stay inside the provider:
 * the core only passes their handles back, so a key can live in secure hardware.
 *
 * @typeParam SigningKey - the provider's handle to a composite signing key.
 * @typeParam DecapsulationKey - the provider's handle to an X-Wing private key.
 */
export interface CryptoProvider<SigningKey, DecapsulationKey> {
  /**
   * Signs `message` bound to `context` (at most 255 bytes) with RFC 10073
   * MLDSA65-ECDSA-P256-SHA512. Returns the 3309-byte ML-DSA-65 signature followed by the DER
   * ECDSA-P256 signature, whose length varies.
   */
  sign(key: SigningKey, message: Uint8Array, context: Uint8Array): Promise<Uint8Array>;

  /**
   * Verifies an RFC 10073 MLDSA65-ECDSA-P256-SHA512 signature. `publicKey` is 2017 bytes: the
   * 1952-byte ML-DSA-65 key, then the 65-byte uncompressed P-256 point. Resolves true only if both
   * halves verify.
   */
  verify(
    publicKey: Uint8Array,
    signature: Uint8Array,
    message: Uint8Array,
    context: Uint8Array,
  ): Promise<boolean>;

  /**
   * X-Wing (HPKE KEM 0x647a) encapsulation to a 1216-byte public key. The encapsulation is 1120
   * bytes and the shared secret 32.
   */
  encapsulate(publicKey: Uint8Array): Promise<Encapsulation>;

  /** Recovers the 32-byte shared secret from a 1120-byte X-Wing encapsulation. */
  decapsulate(key: DecapsulationKey, encapsulation: Uint8Array): Promise<Uint8Array>;

  /** HKDF-SHA256 (RFC 5869), extract then expand, returning `length` bytes. */
  hkdfSha256(
    inputKeyMaterial: Uint8Array,
    salt: Uint8Array,
    info: Uint8Array,
    length: number,
  ): Promise<Uint8Array>;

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

export interface Encapsulation {
  /** 1120 bytes, sent to the holder of the private key. */
  readonly encapsulation: Uint8Array;
  /** 32 bytes, never sent. */
  readonly sharedSecret: Uint8Array;
}
