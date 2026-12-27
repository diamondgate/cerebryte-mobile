package expo.modules.cerebrytecrypto.crypto

import java.security.MessageDigest

/** SHA-256 and SHA-512, from the platform's MessageDigest. */
object Hashes {
  fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

  fun sha512(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
}
