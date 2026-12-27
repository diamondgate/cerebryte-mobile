package expo.modules.cerebrytecrypto.crypto

import java.security.PrivateKey
import java.security.Signature
import javax.crypto.SecretKey

/** Where the Android Keystore holds a key, as KeyInfo.getSecurityLevel reports it. */
enum class KeystoreLevel {
  STRONGBOX,
  TRUSTED_ENVIRONMENT,

  /** Never taken by the app's store. Only a test's store takes it, on an emulator. */
  SOFTWARE,
}

/**
 * Where each half of a signing key is held. The ECDSA P-256 key is in the Keystore at [ecdsa],
 * and never leaves it. The ML-DSA-65 seed is stored wrapped by a Keystore AES-256-GCM key at
 * [seedWrap], but signs in this process's memory, unwrapped for each signature. The app's store
 * takes only StrongBox and the trusted execution environment.
 */
data class SigningKeyProtection(val ecdsa: KeystoreLevel, val seedWrap: KeystoreLevel) {
  /**
   * As JavaScript gets it, `{ mldsa, ecdsa }`, each "hardware" or "software", as on iOS:
   * "hardware" is a key that never leaves secure hardware, and "software" one in this process's
   * memory. The ML-DSA-65 half is therefore software, though its seed is wrapped in hardware.
   */
  val report: Map<String, String>
    get() =
      mapOf(
        "mldsa" to "software",
        "ecdsa" to if (ecdsa == KeystoreLevel.SOFTWARE) "software" else "hardware"
      )
}

/**
 * An RFC 10073 MLDSA65-ECDSA-P256-SHA512 signing key, stored under its id by [SigningKeyStore]:
 * its Keystore keys, and its ML-DSA-65 seed as the Keystore's AES-256-GCM wrapped it. The seed is
 * unwrapped for each signature, and erased, as far as the platform allows, once it is signed with.
 *
 * Release drops the key's handles to its Keystore keys, and its wrapped seed, from memory; the
 * stored key stays. Calls take effect one at a time, and a release waits for a signature under
 * way.
 */
class SigningKey internal constructor(
  /** The id: 16 random bytes, as 32 lowercase hex digits. */
  val id: String,
  publicKey: ByteArray,
  val protection: SigningKeyProtection,
  ecdsaKey: PrivateKey,
  seedWrapKey: SecretKey,
  wrappedSeed: WrappedSeed
) {
  private val publicKeyBytes = publicKey.copyOf()
  private var keys: Keys? = Keys(ecdsaKey, seedWrapKey, wrappedSeed)

  private class Keys(val ecdsa: PrivateKey, val seedWrap: SecretKey, val seed: WrappedSeed)

  /** The 2017-byte composite public key: a copy, which outlives release. */
  val publicKey: ByteArray
    get() = publicKeyBytes.copyOf()

  /**
   * RFC 10073 section 3.2, as the engine signs: ML-DSA-65 over M' with the scheme's label as its
   * context, then ECDSA P-256 with SHA-256 over M'. Returns the 3309-byte ML-DSA-65 signature
   * followed by the DER ECDSA signature, once both verify under the public key. Throws for a
   * context over 255 bytes, and once released.
   */
  fun sign(message: ByteArray, context: ByteArray): ByteArray {
    val representative =
      CompositeSignature.messageRepresentative(message, context)
        ?: throw CryptoFailure.InvalidArgument("sign: the context is over 255 bytes")
    return synchronized(this) {
      val keys = keys ?: throw CryptoFailure.Released("The signing key")
      val mldsa = signMldsa(keys, representative)
      val ecdsa =
        keystore("sign") {
          Signature.getInstance(ECDSA_SIGNATURE).run {
            initSign(keys.ecdsa)
            update(representative)
            sign()
          }
        }
      val signature = mldsa + ecdsa
      // A signature a verifier would refuse, such as one a fault spoilt or a Keystore
      // whose DER is not strict, is refused here instead.
      if (
        !BoringSsl.compositeVerify(
          publicKeyBytes, signature, representative, CompositeSignature.LABEL
        )
      ) {
        throw CryptoFailure.Refused("sign")
      }
      signature
    }
  }

  /** The ML-DSA-65 half, with the seed unwrapped for it alone and then zeroed. */
  private fun signMldsa(keys: Keys, representative: ByteArray): ByteArray {
    val seed = keys.seed.open(keys.seedWrap, id, "sign")
    try {
      return BoringSsl.mldsaSign(seed, representative, CompositeSignature.LABEL)
        ?.takeIf { it.size == CompositeSignature.MLDSA_SIGNATURE_SIZE }
        ?: throw CryptoFailure.Refused("sign")
    } finally {
      seed.fill(0)
    }
  }

  /** Drops the key from memory, so every later sign throws; the stored key stays. Idempotent. */
  fun release() = synchronized(this) { keys = null }

  /** Keeps key material out of logs and string templates. */
  override fun toString() = "SigningKey(redacted)"

  internal companion object {
    const val ECDSA_SIGNATURE = "SHA256withECDSA"
  }
}
