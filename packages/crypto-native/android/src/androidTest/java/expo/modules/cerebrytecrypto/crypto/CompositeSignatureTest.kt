package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * RFC 10073's own vector (Appendix E, id-MLDSA65-ECDSA-P256-SHA512), and the encodings `verify`
 * and `checkPublicKey` must refuse.
 */
@RunWith(AndroidJUnit4::class)
class CompositeSignatureTest {
  private lateinit var publicKey: ByteArray
  private lateinit var message: ByteArray
  private lateinit var context: ByteArray

  /** Over an empty context. */
  private lateinit var signature: ByteArray

  /** Over [context]. Its ECDSA half is high-S. */
  private lateinit var signatureWithContext: ByteArray

  @Before
  fun readVector() {
    val vector = Fixtures.engine("rfc10073-mldsa65-ecdsa-p256-sha512.json")
    publicKey = base64(vector.get("pk"))
    message = base64(vector.get("m"))
    context = base64(vector.get("ctx"))
    signature = base64(vector.get("s"))
    signatureWithContext = base64(vector.get("sWithContext"))
  }

  private fun verify(
    signature: ByteArray,
    context: ByteArray = ByteArray(0),
    publicKey: ByteArray = this.publicKey,
    message: ByteArray = this.message
  ) = CompositeSignature.verify(publicKey, signature, message, context)

  /** The DER ECDSA half of [signature]. */
  private fun ecdsaHalf(signature: ByteArray) =
    signature.copyOfRange(CompositeSignature.MLDSA_SIGNATURE_SIZE, signature.size)

  private fun withEcdsa(signature: ByteArray, der: ByteArray) =
    signature.copyOf(CompositeSignature.MLDSA_SIGNATURE_SIZE) + der

  private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

  @Test
  fun verifiesTheVectorOverAnEmptyContext() {
    assertTrue(CompositeSignature.checkPublicKey(publicKey))
    assertTrue(verify(signature))
  }

  @Test
  fun verifiesTheVectorWithContextAlthoughItsEcdsaHalfIsHighS() {
    val der = ecdsaHalf(signatureWithContext)
    // SEQUENCE { INTEGER r, INTEGER s }, and s is high when it is above (n - 1) / 2.
    val rSize = der[3].toInt()
    val s = der.copyOfRange(6 + rSize, der.size).dropWhile { it == 0.toByte() }.toByteArray()
    val halfOrder = hex("7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8")
    assertEquals(32, s.size)
    assertTrue(java.math.BigInteger(1, s) > java.math.BigInteger(1, halfOrder))
    assertTrue(verify(signatureWithContext, context = context))
  }

  @Test
  fun refusesEachSignatureUnderTheOtherContext() {
    assertFalse(verify(signature, context = context))
    assertFalse(verify(signatureWithContext))
  }

  @Test
  fun refusesAnotherMessage() {
    assertFalse(verify(signature, message = message + bytes(0)))
  }

  @Test
  fun refusesHalvesRecombinedAcrossContexts() {
    val recombined = withEcdsa(signature, ecdsaHalf(signatureWithContext))
    assertFalse(verify(recombined))
    assertFalse(verify(recombined, context = context))
  }

  @Test
  fun refusesAFlippedByteInEitherHalf() {
    for (offset in listOf(0, CompositeSignature.MLDSA_SIGNATURE_SIZE - 1, signature.size - 1)) {
      assertFalse("offset $offset", verify(flipped(signature, offset)))
    }
  }

  @Test
  fun refusesEcdsaHalvesThatAreNotStrictDer() {
    val der = ecdsaHalf(signature)
    val content = der.copyOfRange(2, der.size)
    val rSize = content[1].toInt()
    val r = content.copyOfRange(2, 2 + rSize)
    val rest = content.copyOfRange(2 + rSize, content.size)
    // r with one more leading zero than minimal, the lengths fixed up.
    val paddedR = bytes(0x02, rSize + 1, 0x00) + r
    val nonMinimal = bytes(0x30, content.size + 1) + paddedR + rest
    val cases =
      listOf(
        "a byte after the sequence" to der + bytes(0x00),
        "a long-form sequence length" to bytes(0x30, 0x81, content.size) + content,
        "a non-minimal integer" to nonMinimal,
        "a sequence length one too long" to bytes(0x30, content.size + 1) + content,
        "a truncated sequence" to der.copyOf(der.size - 1),
        "no ECDSA half" to ByteArray(0),
        "a set instead of a sequence" to bytes(0x31) + der.copyOfRange(1, der.size),
      )
    for ((name, bad) in cases) {
      assertFalse(name, verify(withEcdsa(signature, bad)))
    }
  }

  @Test
  fun refusesANegativeIntegerThatReadsAsTheSameScalar() {
    // The high-S half's s has its top bit set, so DER gives it a 0x00 sign byte. Without that
    // byte the INTEGER is negative, though its magnitude is the same s.
    val der = ecdsaHalf(signatureWithContext)
    val rSize = der[3].toInt()
    val sLength = 5 + rSize
    assertEquals(33, der[sLength].toInt())
    assertEquals(0, der[sLength + 1].toInt())
    val negative =
      bytes(0x30, der.size - 3) + der.copyOfRange(2, sLength) + bytes(32) +
        der.copyOfRange(sLength + 2, der.size)
    assertFalse(verify(withEcdsa(signatureWithContext, negative), context = context))
  }

  @Test
  fun refusesASignatureShorterThanTheMldsaHalf() {
    assertFalse(verify(signature.copyOf(CompositeSignature.MLDSA_SIGNATURE_SIZE - 1)))
    assertFalse(verify(ByteArray(0)))
  }

  @Test
  fun takesAContextOfAtMost255Bytes() {
    assertNotNull(CompositeSignature.messageRepresentative(message, ByteArray(255)))
    assertNull(CompositeSignature.messageRepresentative(message, ByteArray(256)))
    assertFalse(verify(signature, context = ByteArray(256)))
  }

  @Test
  fun framesTheMessageRepresentativeAsRfc10073Does() {
    val representative =
      CompositeSignature.messageRepresentative("M".toByteArray(), bytes(1, 2))
    val expected =
      "CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-ECDSA-P256-SHA512".toByteArray() +
        bytes(2, 1, 2) + Hashes.sha512("M".toByteArray())
    assertArrayEquals(expected, representative)
  }

  @Test
  fun refusesPublicKeysThatAreNotCanonical() {
    val point = CompositeSignature.MLDSA_PUBLIC_KEY_SIZE
    val offCurve = flipped(publicKey, publicKey.size - 1)
    val cases =
      mutableListOf(
        "one byte short" to publicKey.copyOf(publicKey.size - 1),
        "one byte long" to publicKey + bytes(0),
        "empty" to ByteArray(0),
        "a point off the curve" to offCurve,
        "all zero" to ByteArray(CompositeSignature.PUBLIC_KEY_SIZE),
      )
    for (prefix in listOf(0x00, 0x02, 0x03, 0x05, 0x06, 0x07)) {
      cases += "point form $prefix" to publicKey.copyOf().also { it[point] = prefix.toByte() }
    }
    for ((name, key) in cases) {
      assertFalse(name, CompositeSignature.checkPublicKey(key))
      assertFalse(name, verify(signature, publicKey = key))
    }
  }

  @Test
  fun verifiesWithAnotherKeyAsFalse() {
    val otherMldsa = flipped(publicKey, 0)
    assertTrue(CompositeSignature.checkPublicKey(otherMldsa))
    assertFalse(verify(signature, publicKey = otherMldsa))
  }
}
