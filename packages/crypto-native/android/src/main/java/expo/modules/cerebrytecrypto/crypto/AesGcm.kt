package expo.modules.cerebrytecrypto.crypto

/** AES-256-GCM with a 32-byte key, a 12-byte nonce and a 16-byte tag, from BoringSSL. */
object AesGcm {
  const val KEY_SIZE = 32
  const val NONCE_SIZE = 12
  const val TAG_SIZE = 16

  /** The ciphertext, then the tag. */
  fun seal(
    key: ByteArray,
    nonce: ByteArray,
    plaintext: ByteArray,
    additionalData: ByteArray
  ): ByteArray {
    checkParameters("aesGcmSeal", key, nonce)
    return BoringSsl.aesGcmSeal(key, nonce, plaintext, additionalData)
      ?: throw CryptoFailure.Refused("aesGcmSeal")
  }

  /** Reverses [seal]. Throws unless the tag authenticates. */
  fun open(
    key: ByteArray,
    nonce: ByteArray,
    ciphertext: ByteArray,
    additionalData: ByteArray
  ): ByteArray {
    checkParameters("aesGcmOpen", key, nonce)
    if (ciphertext.size < TAG_SIZE) {
      throw CryptoFailure.InvalidArgument("aesGcmOpen: the ciphertext is shorter than the tag")
    }
    return BoringSsl.aesGcmOpen(key, nonce, ciphertext, additionalData)
      ?: throw CryptoFailure.Refused("aesGcmOpen")
  }

  private fun checkParameters(operation: String, key: ByteArray, nonce: ByteArray) {
    if (key.size != KEY_SIZE) {
      throw CryptoFailure.InvalidArgument("$operation: the key is not 32 bytes")
    }
    if (nonce.size != NONCE_SIZE) {
      throw CryptoFailure.InvalidArgument("$operation: the nonce is not 12 bytes")
    }
  }
}
