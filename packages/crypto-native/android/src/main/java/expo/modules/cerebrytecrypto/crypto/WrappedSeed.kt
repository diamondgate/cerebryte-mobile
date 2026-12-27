package expo.modules.cerebrytecrypto.crypto

import java.security.GeneralSecurityException
import java.security.ProviderException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * An ML-DSA-65 seed as a Keystore AES-256-GCM key sealed it, with the Keystore's random nonce. The
 * additional data binds it to the signing key's id and to the record format's version, so it
 * opens only as the seed of the key it was made for.
 */
internal class WrappedSeed(nonce: ByteArray, sealed: ByteArray) {
  private val nonceBytes = nonce.copyOf()
  private val sealedBytes = sealed.copyOf()

  val nonce: ByteArray
    get() = nonceBytes.copyOf()

  val sealed: ByteArray
    get() = sealedBytes.copyOf()

  /**
   * The seed, which the caller must zero once it is done with it. Throws Unrecognized unless it
   * authenticates under [key] as the seed of the key [id].
   */
  fun open(key: SecretKey, id: String, operation: String): ByteArray {
    val seed =
      keystore(operation) {
        try {
          Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_SIZE * 8, nonceBytes))
            updateAAD(additionalData(id))
            doFinal(sealedBytes)
          }
        } catch (badTag: AEADBadTagException) {
          throw CryptoFailure.Unrecognized(operation)
        }
      }
    if (seed.size != SEED_SIZE) {
      seed.fill(0)
      throw CryptoFailure.Unrecognized(operation)
    }
    return seed
  }

  /** Keeps the sealed seed out of logs and string templates. */
  override fun toString() = "WrappedSeed(redacted)"

  companion object {
    const val SEED_SIZE = 32
    const val NONCE_SIZE = 12
    const val TAG_SIZE = 16
    const val SEALED_SIZE = SEED_SIZE + TAG_SIZE
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    /** The additional data: the record format's tag, which names its version, then the id. */
    fun additionalData(id: String): ByteArray =
      SigningKeyRecord.TAG + id.toByteArray(Charsets.US_ASCII)

    /** [seed] sealed under [key], with a nonce the Keystore draws, for the key [id]. */
    fun seal(key: SecretKey, id: String, seed: ByteArray, operation: String): WrappedSeed {
      val (nonce, sealed) =
        keystore(operation) {
          Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.ENCRYPT_MODE, key)
            updateAAD(additionalData(id))
            val sealed = doFinal(seed)
            iv to sealed
          }
        }
      if (nonce?.size != NONCE_SIZE || sealed.size != SEALED_SIZE) {
        throw CryptoFailure.Refused(operation)
      }
      return WrappedSeed(nonce, sealed)
    }
  }
}

/** Runs [body], naming [operation] in any refusal of the Keystore's. */
internal inline fun <Result> keystore(operation: String, body: () -> Result): Result =
  try {
    body()
  } catch (failure: GeneralSecurityException) {
    throw CryptoFailure.Keystore(operation, failure)
  } catch (failure: ProviderException) {
    throw CryptoFailure.Keystore(operation, failure)
  }
