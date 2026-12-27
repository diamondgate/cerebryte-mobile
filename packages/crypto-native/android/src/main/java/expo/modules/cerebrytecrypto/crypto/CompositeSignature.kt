package expo.modules.cerebrytecrypto.crypto

/**
 * RFC 10073 MLDSA65-ECDSA-P256-SHA512 verification on BoringSSL, as the engine verifies: ML-DSA-65
 * and ecdsa-with-SHA256 on P-256, with SHA-512 as the pre-hash.
 *
 * Both halves must verify. A high-S ECDSA half is accepted, as the RFC accepts it, so signatures
 * are malleable and their bytes must never serve as an identifier.
 */
object CompositeSignature {
  /** ASCII "CompositeAlgorithmSignatures2025" (RFC 10073 section 2.2). */
  private val PREFIX = "CompositeAlgorithmSignatures2025".toByteArray(Charsets.US_ASCII)

  /** Bound into M' and also passed to ML-DSA as its own context (section 3.2, steps 2 and 4). */
  internal val LABEL = "COMPSIG-MLDSA65-ECDSA-P256-SHA512".toByteArray(Charsets.US_ASCII)

  /** len(ctx) is a single byte (section 2.2). */
  const val MAX_CONTEXT_SIZE = 255
  const val MLDSA_PUBLIC_KEY_SIZE = 1952
  const val MLDSA_SIGNATURE_SIZE = 3309

  /** The uncompressed X9.62 point, 0x04 || x || y (section 4). */
  const val ECDSA_PUBLIC_KEY_SIZE = 65
  const val PUBLIC_KEY_SIZE = MLDSA_PUBLIC_KEY_SIZE + ECDSA_PUBLIC_KEY_SIZE

  /**
   * M' := Prefix || Label || len(ctx) || ctx || SHA-512(M) (section 2.2), or null for a context
   * longer than 255 bytes.
   */
  fun messageRepresentative(message: ByteArray, context: ByteArray): ByteArray? {
    if (context.size > MAX_CONTEXT_SIZE) return null
    return PREFIX + LABEL + byteArrayOf(context.size.toByte()) + context + Hashes.sha512(message)
  }

  /**
   * Whether [publicKey] is a composite public key that [verify] accepts: mldsaPK || tradPK
   * (section 4.1), each half parsing and re-encoding to exactly the bytes given.
   */
  fun checkPublicKey(publicKey: ByteArray): Boolean =
    publicKey.size == PUBLIC_KEY_SIZE && BoringSsl.compositeCheckPublicKey(publicKey)

  /**
   * Section 3.3: true only if both halves verify. The ECDSA half must be DER that re-encodes to
   * exactly the bytes received, as section 4 requires DER. False for a failed check and for any
   * malformed input; it never throws.
   */
  fun verify(
    publicKey: ByteArray,
    signature: ByteArray,
    message: ByteArray,
    context: ByteArray
  ): Boolean {
    val representative = messageRepresentative(message, context) ?: return false
    return publicKey.size == PUBLIC_KEY_SIZE &&
      signature.size > MLDSA_SIGNATURE_SIZE &&
      BoringSsl.compositeVerify(publicKey, signature, representative, LABEL)
  }
}
