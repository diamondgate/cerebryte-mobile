package expo.modules.cerebrytecrypto.crypto

import java.security.SecureRandom

/** Cryptographically secure random bytes from the platform's default SecureRandom. */
object SecureRandomBytes {
  /** The most bytes one call returns. The JavaScript adapter asks for no more at a time. */
  const val MAX_LENGTH = 65_536

  private val random = SecureRandom()

  /**
   * Takes the length as JavaScript sends it, a Double, so NaN, infinities, fractions and huge
   * values are refused here instead of truncating in a conversion to Int.
   */
  fun bytes(length: Double): ByteArray {
    require(
      length.isFinite() && length % 1.0 == 0.0 && length >= 0.0 && length <= MAX_LENGTH.toDouble()
    ) { "randomBytes: length $length is not a whole number from 0 to $MAX_LENGTH" }
    return ByteArray(length.toInt()).also(random::nextBytes)
  }
}
