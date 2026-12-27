package expo.modules.cerebrytecrypto.crypto

/**
 * The JNI shim over BoringSSL, libcerebryte_crypto.so, which links in the release
 * android/boringssl.json pins. Only this package calls it: the classes here check every argument
 * first and name the call a refusal comes from. Each function refuses with null, false or 0, and
 * copies its arrays before it reads them.
 */
internal object BoringSsl {
  init {
    System.loadLibrary("cerebryte_crypto")
  }

  external fun compositeCheckPublicKey(publicKey: ByteArray): Boolean

  external fun compositeVerify(
    publicKey: ByteArray,
    signature: ByteArray,
    representative: ByteArray,
    mldsaContext: ByteArray
  ): Boolean

  /** A key to free with [xwingFree], its public key written to [publicKey]; 0 on failure. */
  external fun xwingGenerate(publicKey: ByteArray): Long

  external fun xwingFromSeed(seed: ByteArray, publicKey: ByteArray): Long

  external fun xwingDecapsulate(key: Long, encapsulation: ByteArray): ByteArray?

  external fun xwingFree(key: Long)

  /** A context to free with [hpkeFree], its encapsulation written to [encapsulation]; 0 if none. */
  external fun hpkeSetupSender(
    recipientPublicKey: ByteArray,
    info: ByteArray,
    encapsulation: ByteArray
  ): Long

  external fun hpkeSetupRecipient(key: Long, encapsulation: ByteArray, info: ByteArray): Long

  external fun hpkeSeal(context: Long, additionalData: ByteArray, plaintext: ByteArray): ByteArray?

  external fun hpkeOpen(context: Long, additionalData: ByteArray, ciphertext: ByteArray): ByteArray?

  external fun hpkeFree(context: Long)

  external fun aesGcmSeal(
    key: ByteArray,
    nonce: ByteArray,
    plaintext: ByteArray,
    additionalData: ByteArray
  ): ByteArray?

  external fun aesGcmOpen(
    key: ByteArray,
    nonce: ByteArray,
    ciphertext: ByteArray,
    additionalData: ByteArray
  ): ByteArray?
}
