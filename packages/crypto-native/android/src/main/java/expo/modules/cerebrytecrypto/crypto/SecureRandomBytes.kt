package expo.modules.cerebrytecrypto.crypto

import java.security.SecureRandom

/** Cryptographically secure random bytes from the platform's default SecureRandom. */
object SecureRandomBytes {
  /** The most bytes one call returns. The JavaScript adapter holds calls to the same limit. */
  const val MAX_LENGTH = 65_536

  private val random = SecureRandom()

  fun bytes(length: Int): ByteArray {
    require(length in 0..MAX_LENGTH) { "randomBytes: length $length is outside 0 to $MAX_LENGTH" }
    return ByteArray(length).also(random::nextBytes)
  }
}
