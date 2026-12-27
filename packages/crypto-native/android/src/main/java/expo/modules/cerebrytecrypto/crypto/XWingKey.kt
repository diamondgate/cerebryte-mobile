package expo.modules.cerebrytecrypto.crypto

/**
 * An X-Wing (draft-connolly-cfrg-xwing-kem-06) private key in BoringSSL's memory. Secure hardware
 * holds no X25519 key, so it is a software key, as the engine's prekeys are.
 *
 * Release frees the key, and BoringSSL cleanses its memory as it frees it.
 */
class XWingKey private constructor(pointer: Long, publicKey: ByteArray) {
  private val key = NativeObject(pointer, "The X-Wing key", BoringSsl::xwingFree)
  private val publicKeyBytes = publicKey

  /** The 1216-byte public key: a copy, which outlives release. */
  val publicKey: ByteArray
    get() = publicKeyBytes.copyOf()

  companion object {
    const val SEED_SIZE = 32

    /** ML-KEM-768's 1184-byte encapsulation key, then the 32-byte X25519 public key. */
    const val PUBLIC_KEY_SIZE = 1216

    /** ML-KEM-768's 1088-byte ciphertext, then the 32-byte X25519 ephemeral public key. */
    const val ENCAPSULATION_SIZE = 1120

    /** A fresh key from BoringSSL's secure random source. */
    fun generate(): XWingKey {
      val publicKey = ByteArray(PUBLIC_KEY_SIZE)
      val pointer = BoringSsl.xwingGenerate(publicKey)
      if (pointer == 0L) throw CryptoFailure.Refused("generateDecapsulationKey")
      return XWingKey(pointer, publicKey)
    }

    /**
     * The key whose private key is the 32-byte [seed], X-Wing's own private key encoding (not
     * HPKE DeriveKeyPair input). For the engine's vectors only: production keys are generated.
     */
    fun fromSeed(seed: ByteArray): XWingKey {
      if (seed.size != SEED_SIZE) {
        throw CryptoFailure.InvalidArgument("decapsulationKeyFromSeed: the seed is not 32 bytes")
      }
      val publicKey = ByteArray(PUBLIC_KEY_SIZE)
      val pointer = BoringSsl.xwingFromSeed(seed, publicKey)
      if (pointer == 0L) throw CryptoFailure.Refused("decapsulationKeyFromSeed")
      return XWingKey(pointer, publicKey)
    }

    /**
     * Whether HPKE will encapsulate to [publicKey], as the engine checks a prekey: 1216 bytes to
     * which an HPKE sender sets up. BoringSSL applies the KEM's key checks there: every ML-KEM-768
     * coefficient below q, and an X25519 key whose shared secret is not all zero. Never throws.
     */
    fun checkEncapsulationKey(publicKey: ByteArray): Boolean {
      if (publicKey.size != PUBLIC_KEY_SIZE) return false
      val context =
        BoringSsl.hpkeSetupSender(publicKey, ByteArray(0), ByteArray(ENCAPSULATION_SIZE))
      if (context == 0L) return false
      BoringSsl.hpkeFree(context)
      return true
    }
  }

  /**
   * X-Wing's own Decapsulate: the 32-byte shared secret for a 1120-byte [encapsulation]. ML-KEM
   * rejects implicitly, so a ciphertext made for another key gives another secret.
   */
  fun decapsulate(encapsulation: ByteArray): ByteArray {
    if (encapsulation.size != ENCAPSULATION_SIZE) {
      throw CryptoFailure.InvalidArgument("decapsulate: the encapsulation is not 1120 bytes")
    }
    return key.use { pointer ->
      BoringSsl.xwingDecapsulate(pointer, encapsulation)
        ?: throw CryptoFailure.Refused("decapsulate")
    }
  }

  /** Runs [body] with the native key, under the key's lock, so a release waits for it. */
  internal fun <Result> use(body: (Long) -> Result): Result = key.use(body)

  /** Frees the private key, so every later use throws. Idempotent. */
  fun release() = key.release()
}
