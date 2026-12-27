package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The JNI shim's own length checks, called past the Kotlin checks in front of them: every input of
 * a wrong length, and every output array of a wrong length, is refused with null, false or 0, and
 * nothing is written. Run under a sanitizer, these reach every bounds check the shim makes.
 */
@RunWith(AndroidJUnit4::class)
class ShimTest {
  private val label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512".toByteArray(Charsets.US_ASCII)
  private val info = "shim test".toByteArray(Charsets.US_ASCII)

  /** Sizes around [size], and none. */
  private fun around(size: Int) = listOf(0, 1, size - 1, size + 1)

  @Test
  fun refusesACompositeKeyOfAnyOtherLength() {
    val vector = Fixtures.engine("rfc10073-mldsa65-ecdsa-p256-sha512.json")
    val publicKey = base64(vector.get("pk"))
    assertTrue(BoringSsl.compositeCheckPublicKey(publicKey))
    for (size in around(CompositeSignature.PUBLIC_KEY_SIZE)) {
      assertFalse("$size bytes", BoringSsl.compositeCheckPublicKey(publicKey.copyOf(size)))
    }
  }

  @Test
  fun refusesASignatureWithNoEcdsaHalfOrAKeyOfAnyOtherLength() {
    val vector = Fixtures.engine("rfc10073-mldsa65-ecdsa-p256-sha512.json")
    val publicKey = base64(vector.get("pk"))
    val signature = base64(vector.get("s"))
    val message = base64(vector.get("m"))
    val representative = CompositeSignature.messageRepresentative(message, ByteArray(0))!!
    assertTrue(BoringSsl.compositeVerify(publicKey, signature, representative, label))

    val mldsaSize = CompositeSignature.MLDSA_SIGNATURE_SIZE
    for (size in listOf(0, 1, 70, mldsaSize - 1, mldsaSize)) {
      assertFalse(
        "a signature of $size bytes",
        BoringSsl.compositeVerify(publicKey, signature.copyOf(size), representative, label)
      )
    }
    for (size in around(CompositeSignature.PUBLIC_KEY_SIZE)) {
      assertFalse(
        "a key of $size bytes",
        BoringSsl.compositeVerify(publicKey.copyOf(size), signature, representative, label)
      )
    }
    assertFalse(
      "a signature with bytes after its DER",
      BoringSsl.compositeVerify(publicKey, signature + ByteArray(1), representative, label)
    )
  }

  @Test
  fun writesAnMldsaPublicKeyOnlyFromASeedOfItsLengthToAnArrayOfItsLength() {
    val seed = ByteArray(WrappedSeed.SEED_SIZE) { it.toByte() }
    val publicKey = ByteArray(CompositeSignature.MLDSA_PUBLIC_KEY_SIZE)
    assertTrue(BoringSsl.mldsaPublicKey(seed, publicKey))
    assertFalse(publicKey.all { it == 0.toByte() })
    for (size in around(CompositeSignature.MLDSA_PUBLIC_KEY_SIZE)) {
      val out = ByteArray(size)
      assertFalse("$size bytes", BoringSsl.mldsaPublicKey(seed, out))
      assertTrue("$size bytes", out.all { it == 0.toByte() })
    }
    for (size in around(WrappedSeed.SEED_SIZE)) {
      val out = ByteArray(CompositeSignature.MLDSA_PUBLIC_KEY_SIZE)
      assertFalse("a seed of $size bytes", BoringSsl.mldsaPublicKey(seed.copyOf(size), out))
      assertTrue("a seed of $size bytes", out.all { it == 0.toByte() })
    }
  }

  @Test
  fun signsWithMldsaOnlyFromASeedOfItsLengthUnderAContextOfAtMost255Bytes() {
    val seed = ByteArray(WrappedSeed.SEED_SIZE) { it.toByte() }
    val representative = ByteArray(0)
    for (context in listOf(ByteArray(0), label, ByteArray(255))) {
      val signature = BoringSsl.mldsaSign(seed, representative, context)
      assertEquals(
        "a context of ${context.size}",
        CompositeSignature.MLDSA_SIGNATURE_SIZE,
        signature?.size
      )
    }
    assertNull("a context of 256", BoringSsl.mldsaSign(seed, representative, ByteArray(256)))
    for (size in around(WrappedSeed.SEED_SIZE)) {
      assertNull("a seed of $size bytes", BoringSsl.mldsaSign(seed.copyOf(size), label, label))
    }
  }

  @Test
  fun writesAnXWingPublicKeyOnlyToAnArrayOfItsLength() {
    for (size in around(XWingKey.PUBLIC_KEY_SIZE)) {
      val out = ByteArray(size)
      assertEquals("$size bytes", 0L, BoringSsl.xwingGenerate(out))
      assertTrue("$size bytes", out.all { it == 0.toByte() })
    }
    val seed = ByteArray(XWingKey.SEED_SIZE) { it.toByte() }
    for (size in around(XWingKey.PUBLIC_KEY_SIZE)) {
      val out = ByteArray(size)
      assertEquals("$size bytes", 0L, BoringSsl.xwingFromSeed(seed, out))
      assertTrue("$size bytes", out.all { it == 0.toByte() })
    }
    for (size in around(XWingKey.SEED_SIZE)) {
      assertEquals(
        "a seed of $size bytes",
        0L,
        BoringSsl.xwingFromSeed(ByteArray(size), ByteArray(XWingKey.PUBLIC_KEY_SIZE))
      )
    }
    val out = ByteArray(XWingKey.PUBLIC_KEY_SIZE)
    val key = BoringSsl.xwingGenerate(out)
    assertNotEquals(0L, key)
    BoringSsl.xwingFree(key)
  }

  @Test
  fun refusesAnEncapsulationOfAnyOtherLength() {
    val publicKey = ByteArray(XWingKey.PUBLIC_KEY_SIZE)
    val key = BoringSsl.xwingFromSeed(ByteArray(XWingKey.SEED_SIZE), publicKey)
    assertNotEquals(0L, key)
    try {
      for (size in around(XWingKey.ENCAPSULATION_SIZE)) {
        assertNull("$size bytes", BoringSsl.xwingDecapsulate(key, ByteArray(size)))
        assertEquals("$size bytes", 0L, BoringSsl.hpkeSetupRecipient(key, ByteArray(size), info))
      }
    } finally {
      BoringSsl.xwingFree(key)
    }
  }

  @Test
  fun writesAnEncapsulationOnlyToAnArrayOfItsLength() {
    val publicKey = ByteArray(XWingKey.PUBLIC_KEY_SIZE)
    val key = BoringSsl.xwingFromSeed(ByteArray(XWingKey.SEED_SIZE), publicKey)
    BoringSsl.xwingFree(key)
    for (size in around(XWingKey.ENCAPSULATION_SIZE)) {
      val out = ByteArray(size)
      assertEquals("$size bytes", 0L, BoringSsl.hpkeSetupSender(publicKey, info, out))
      assertTrue("$size bytes", out.all { it == 0.toByte() })
    }
    for (size in around(XWingKey.PUBLIC_KEY_SIZE)) {
      val out = ByteArray(XWingKey.ENCAPSULATION_SIZE)
      val other = publicKey.copyOf(size)
      assertEquals("a key of $size bytes", 0L, BoringSsl.hpkeSetupSender(other, info, out))
    }
  }

  @Test
  fun opensNothingShorterThanTheTagAndLeavesTheContextAsItWas() {
    val publicKey = ByteArray(XWingKey.PUBLIC_KEY_SIZE)
    val key = BoringSsl.xwingFromSeed(ByteArray(XWingKey.SEED_SIZE), publicKey)
    val encapsulation = ByteArray(XWingKey.ENCAPSULATION_SIZE)
    val sender = BoringSsl.hpkeSetupSender(publicKey, info, encapsulation)
    val recipient = BoringSsl.hpkeSetupRecipient(key, encapsulation, info)
    try {
      assertNotEquals(0L, sender)
      assertNotEquals(0L, recipient)
      val sealed = BoringSsl.hpkeSeal(sender, ByteArray(0), ByteArray(0))!!
      assertEquals(AesGcm.TAG_SIZE, sealed.size)
      for (size in 0 until AesGcm.TAG_SIZE) {
        assertNull("$size bytes", BoringSsl.hpkeOpen(recipient, ByteArray(0), sealed.copyOf(size)))
      }
      assertArrayEquals(ByteArray(0), BoringSsl.hpkeOpen(recipient, ByteArray(0), sealed))
    } finally {
      BoringSsl.hpkeFree(sender)
      BoringSsl.hpkeFree(recipient)
      BoringSsl.xwingFree(key)
    }
  }

  @Test
  fun refusesAnAesKeyNonceOrCiphertextOfAnyOtherLength() {
    val key = ByteArray(AesGcm.KEY_SIZE)
    val nonce = ByteArray(AesGcm.NONCE_SIZE)
    val empty = ByteArray(0)
    val sealed = BoringSsl.aesGcmSeal(key, nonce, empty, empty)!!
    assertEquals(AesGcm.TAG_SIZE, sealed.size)
    for (size in around(AesGcm.KEY_SIZE)) {
      assertNull("seal, key of $size", BoringSsl.aesGcmSeal(ByteArray(size), nonce, empty, empty))
      assertNull("open, key of $size", BoringSsl.aesGcmOpen(ByteArray(size), nonce, sealed, empty))
    }
    for (size in around(AesGcm.NONCE_SIZE)) {
      assertNull("seal, nonce of $size", BoringSsl.aesGcmSeal(key, ByteArray(size), empty, empty))
      assertNull("open, nonce of $size", BoringSsl.aesGcmOpen(key, ByteArray(size), sealed, empty))
    }
    for (size in 0 until AesGcm.TAG_SIZE) {
      assertNull("open, $size bytes", BoringSsl.aesGcmOpen(key, nonce, sealed.copyOf(size), empty))
    }
    assertArrayEquals(empty, BoringSsl.aesGcmOpen(key, nonce, sealed, empty))
  }
}
