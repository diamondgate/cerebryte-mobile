package expo.modules.cerebrytecrypto.crypto

import android.security.keystore.KeyProperties
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.Signature
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Signing keys as the Keystore and BoringSSL make them. Each signature is checked with
 * `CompositeSignature.verify`, which the provider transcript holds to the core's verifier, and
 * SignaturesForTheCoreTest has the core's verifier check some itself. SigningKeyStoreTest covers
 * storing them.
 */
@RunWith(AndroidJUnit4::class)
class SigningKeyTest {
  private val message = "a signed object".toByteArray(Charsets.US_ASCII)
  private val context = "cerebryte test context".toByteArray(Charsets.US_ASCII)
  private val keys = TestSigningKeys()

  @After fun deleteKeys() = keys.deleteAll()

  private fun verify(
    signature: ByteArray,
    key: SigningKey,
    message: ByteArray = this.message,
    context: ByteArray = this.context
  ) = CompositeSignature.verify(key.publicKey, signature, message, context)

  @Test
  fun signsWhatVerifyAccepts() {
    val key = keys.generate()
    assertTrue(CompositeSignature.checkPublicKey(key.publicKey))
    for (context in listOf(ByteArray(0), byteArrayOf(7), ByteArray(255) { 0xc7.toByte() })) {
      val signature = key.sign(message, context)
      assertTrue("a context of ${context.size}", verify(signature, key, context = context))
    }
    assertTrue(verify(key.sign(ByteArray(0), context), key, message = ByteArray(0)))
  }

  /** The ECDSA half is strict DER the platform's own ECDSA takes, over M' with SHA-256. */
  @Test
  fun laysOutTheMldsaHalfThenStrictDerEcdsa() {
    val key = keys.generate()
    val signature = key.sign(message, context)
    val der = signature.copyOfRange(CompositeSignature.MLDSA_SIGNATURE_SIZE, signature.size)
    assertTrue("${der.size} bytes", der.size in 8..72)
    val certificate =
      TestSigningKeys.keyStore().getCertificate(SigningKeyStore.aliases(key.id)[0])
    val representative = CompositeSignature.messageRepresentative(message, context)!!
    val platform =
      Signature.getInstance(SigningKey.ECDSA_SIGNATURE).run {
        initVerify(certificate.publicKey)
        update(representative)
        verify(der)
      }
    assertTrue(platform)
    assertArrayEquals(
      key.publicKey.copyOfRange(CompositeSignature.MLDSA_PUBLIC_KEY_SIZE, key.publicKey.size),
      SigningKeyStore.ecdsaPoint(certificate.publicKey)
    )
  }

  /** Hedged ML-DSA and randomized ECDSA: each half differs between two signatures of a message. */
  @Test
  fun signsTheSameMessageDifferentlyEachTime() {
    val key = keys.generate()
    val first = key.sign(message, context)
    val second = key.sign(message, context)
    val size = CompositeSignature.MLDSA_SIGNATURE_SIZE
    assertFalse("ML-DSA-65 half", first.copyOf(size).contentEquals(second.copyOf(size)))
    assertFalse(
      "ECDSA half",
      first.copyOfRange(size, first.size).contentEquals(second.copyOfRange(size, second.size))
    )
    assertTrue(verify(first, key))
    assertTrue(verify(second, key))
  }

  @Test
  fun signatureFailsUnderAnotherContextMessageKeyOrBit() {
    val key = keys.generate()
    val other = keys.generate()
    val signature = key.sign(message, context)
    assertFalse(verify(signature, key, context = ByteArray(0)))
    assertFalse(verify(signature, key, context = context + byteArrayOf(0)))
    assertFalse(verify(signature, key, message = message + byteArrayOf(0)))
    assertFalse(verify(signature, other))
    for (offset in listOf(0, CompositeSignature.MLDSA_SIGNATURE_SIZE - 1, signature.size - 1)) {
      assertFalse("offset $offset", verify(flipped(signature, offset), key))
    }
  }

  /** The label binds both halves: in M', and as ML-DSA-65's own context. */
  @Test
  fun signatureFailsUnderAnotherLabel() {
    val key = keys.generate()
    val signature = key.sign(message, context)
    val representative = CompositeSignature.messageRepresentative(message, context)!!
    val label = CompositeSignature.LABEL
    val otherLabel = "COMPSIG-MLDSA65-ECDSA-P256-SHA256".toByteArray(Charsets.US_ASCII)
    val prefix = "CompositeAlgorithmSignatures2025".toByteArray(Charsets.US_ASCII)
    val otherRepresentative =
      prefix + otherLabel + byteArrayOf(context.size.toByte()) + context + Hashes.sha512(message)
    assertEquals(representative.size, otherRepresentative.size)
    assertTrue(BoringSsl.compositeVerify(key.publicKey, signature, representative, label))
    assertFalse(BoringSsl.compositeVerify(key.publicKey, signature, representative, otherLabel))
    assertFalse(BoringSsl.compositeVerify(key.publicKey, signature, otherRepresentative, label))
    assertFalse(BoringSsl.compositeVerify(key.publicKey, signature, representative, ByteArray(0)))
  }

  @Test
  fun refusesAContextOver255Bytes() {
    val key = keys.generate()
    val failure = assertThrows("a context of 256") { key.sign(message, ByteArray(256)) }
    assertTrue(failure is CryptoFailure.InvalidArgument)
    assertEquals("sign: the context is over 255 bytes", failure.message)
  }

  @Test
  fun refusesToSignOnceReleased() {
    val key = keys.generate()
    key.release()
    key.release()
    val failure = assertThrows("released") { key.sign(message, context) }
    assertTrue(failure is CryptoFailure.Released)
    assertEquals("The signing key is released", failure.message)
  }

  /**
   * On a device, both Keystore keys in StrongBox or a trusted execution environment, never
   * software. An emulator's Keystore may be software, which the test store takes there and the
   * report says. Logs which it was, for CI to note.
   */
  @Test
  fun reportsWhereEachHalfIsHeld() {
    val key = keys.generate()
    val hardware = setOf(KeystoreLevel.STRONGBOX, KeystoreLevel.TRUSTED_ENVIRONMENT)
    if (!TestSigningKeys.ON_EMULATOR) {
      assertTrue("${key.protection.ecdsa}", key.protection.ecdsa in hardware)
      assertTrue("${key.protection.seedWrap}", key.protection.seedWrap in hardware)
    }
    val ecdsa = if (key.protection.ecdsa in hardware) "hardware" else "software"
    assertEquals(mapOf("mldsa" to "software", "ecdsa" to ecdsa), key.protection.report)
    // The level as KeyInfo gives it, read here without the store's own mapping.
    val levels =
      mapOf(
        KeyProperties.SECURITY_LEVEL_STRONGBOX to KeystoreLevel.STRONGBOX,
        KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT to KeystoreLevel.TRUSTED_ENVIRONMENT,
        KeyProperties.SECURITY_LEVEL_SOFTWARE to KeystoreLevel.SOFTWARE,
      )
    val (ecdsaAlias, seedWrapAlias) = SigningKeyStore.aliases(key.id)
    assertEquals(levels[TestSigningKeys.keyInfo(ecdsaAlias).securityLevel], key.protection.ecdsa)
    assertEquals(
      levels[TestSigningKeys.keyInfo(seedWrapAlias).securityLevel],
      key.protection.seedWrap
    )
    Log.i(
      LOG_TAG,
      "Keystore levels: ecdsa ${key.protection.ecdsa}, seedWrap ${key.protection.seedWrap}"
    )
  }

  @Test
  fun neverWritesKeyMaterialIntoItsDescription() {
    val key = keys.generate()
    assertEquals("SigningKey(redacted)", "$key")
    val seed = WrappedSeed(ByteArray(WrappedSeed.NONCE_SIZE), ByteArray(WrappedSeed.SEALED_SIZE))
    assertEquals("WrappedSeed(redacted)", "$seed")
  }

  companion object {
    const val LOG_TAG = "CerebryteCryptoTest"
  }
}
