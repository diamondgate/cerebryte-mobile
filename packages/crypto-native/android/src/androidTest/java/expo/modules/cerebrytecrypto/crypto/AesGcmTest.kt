package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AesGcmTest {
  private val key = ByteArray(32) { it.toByte() }
  private val nonce = ByteArray(12) { (0xa0 + it).toByte() }
  private val aad = "header".toByteArray()

  /**
   * The test case of McGrew and Viega's GCM specification with a 256-bit key, an empty plaintext
   * and no associated data (test case 13).
   */
  @Test
  fun givesTheSpecificationsTagForAnEmptyPlaintext() {
    val sealed = AesGcm.seal(ByteArray(32), ByteArray(12), ByteArray(0), ByteArray(0))
    assertArrayEquals(hex("530f8afbc74536b9a963b4f1c4cb738b"), sealed)
  }

  @Test
  fun opensWhatItSeals() {
    val plaintext = "payload".toByteArray()
    val sealed = AesGcm.seal(key, nonce, plaintext, aad)
    assertEquals(plaintext.size + AesGcm.TAG_SIZE, sealed.size)
    assertArrayEquals(plaintext, AesGcm.open(key, nonce, sealed, aad))
  }

  @Test
  fun refusesAnythingThatDoesNotAuthenticate() {
    val sealed = AesGcm.seal(key, nonce, byteArrayOf(1, 2), aad)
    val attempts =
      listOf(
        "a flipped tag" to { AesGcm.open(key, nonce, flipped(sealed, sealed.size - 1), aad) },
        "other data" to { AesGcm.open(key, nonce, sealed, ByteArray(0)) },
        "another nonce" to { AesGcm.open(key, flipped(nonce, 0), sealed, aad) },
        "another key" to { AesGcm.open(flipped(key, 0), nonce, sealed, aad) },
      )
    for ((name, attempt) in attempts) {
      val error = assertThrows(name, attempt)
      assertTrue(name, error is CryptoFailure.Refused)
      assertEquals(name, "aesGcmOpen: refused by BoringSSL", error.message)
    }
  }

  @Test
  fun refusesKeysNoncesAndCiphertextsOfTheWrongLength() {
    val empty = ByteArray(0)
    val tagOnly = ByteArray(16)
    for (size in listOf(0, 16, 31, 33)) {
      assertThrows("seal, key of $size") { AesGcm.seal(ByteArray(size), nonce, empty, empty) }
      assertThrows("open, key of $size") { AesGcm.open(ByteArray(size), nonce, tagOnly, empty) }
    }
    for (size in listOf(0, 11, 13, 16)) {
      assertThrows("seal, nonce of $size") { AesGcm.seal(key, ByteArray(size), empty, empty) }
      assertThrows("open, nonce of $size") { AesGcm.open(key, ByteArray(size), tagOnly, empty) }
    }
    val error = assertThrows("short") { AesGcm.open(key, nonce, ByteArray(15), ByteArray(0)) }
    assertTrue(error is CryptoFailure.InvalidArgument)
    assertEquals("aesGcmOpen: the ciphertext is shorter than the tag", error.message)
  }
}
