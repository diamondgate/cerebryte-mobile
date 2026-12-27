package expo.modules.cerebrytecrypto.crypto

/**
 * A stored signing key's record file, of a fixed size:
 *
 * ```
 * tag || composite public key (2017 bytes) || nonce (12 bytes) || sealed seed (32 + 16 bytes)
 * ```
 *
 * The tag names the kind of record and the format's version. The sealed seed is the ML-DSA-65 seed
 * as the key's Keystore AES-256-GCM key sealed it, under additional data of the tag and the id
 * (see [WrappedSeed]). The public key is the one the key had when it was made: a load checks the
 * key its seed and its Keystore ECDSA key give is that one.
 */
internal object SigningKeyRecord {
  val TAG = "cerebryte-android-signing-key-v1\n".toByteArray(Charsets.US_ASCII)
  val SIZE =
    TAG.size + CompositeSignature.PUBLIC_KEY_SIZE + WrappedSeed.NONCE_SIZE + WrappedSeed.SEALED_SIZE

  class Parts(val publicKey: ByteArray, val seed: WrappedSeed)

  fun encode(publicKey: ByteArray, seed: WrappedSeed): ByteArray {
    require(publicKey.size == CompositeSignature.PUBLIC_KEY_SIZE) { "not a composite public key" }
    return TAG + publicKey + seed.nonce + seed.sealed
  }

  /** The record's parts, or null unless it is [SIZE] bytes starting with [TAG]. */
  fun parse(record: ByteArray): Parts? {
    if (record.size != SIZE || !record.copyOf(TAG.size).contentEquals(TAG)) return null
    var offset = TAG.size
    fun take(count: Int) = record.copyOfRange(offset, offset + count).also { offset += count }
    val publicKey = take(CompositeSignature.PUBLIC_KEY_SIZE)
    val nonce = take(WrappedSeed.NONCE_SIZE)
    val sealed = take(WrappedSeed.SEALED_SIZE)
    return Parts(publicKey, WrappedSeed(nonce, sealed))
  }
}
