package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The engine's xwing.json (draft-connolly-cfrg-xwing-kem-06), and the encapsulation key check. As
 * on iOS, the vectors check the public key from the seed and decapsulation; the HPKE tests check
 * encapsulation by opening what it sealed.
 */
@RunWith(AndroidJUnit4::class)
class XWingTest {
  private fun cases(): List<JSONObject> =
    Fixtures.engine("xwing.json").getJSONArray("cases").objects()

  private fun vectorPublicKey() = base64(cases().first().get("public_key"))

  @Test
  fun derivesThePublicKeyAndDecapsulatesAsEveryVectorDoes() {
    val cases = cases()
    assertEquals(7, cases.size)
    for (vector in cases) {
      val name = vector.optString("name", "?")
      withSeed(base64(vector.get("seed"))) { key ->
        assertArrayEquals(name, base64(vector.get("public_key")), key.publicKey)
        assertArrayEquals(
          name,
          base64(vector.get("ss")),
          key.decapsulate(base64(vector.get("ciphertext")))
        )
        assertTrue(name, XWingKey.checkEncapsulationKey(key.publicKey))
      }
    }
  }

  @Test
  fun refusesASeedThatIsNot32Bytes() {
    for (size in listOf(0, 31, 33, 64)) {
      val error = assertThrows("$size bytes") { XWingKey.fromSeed(ByteArray(size)) }
      assertTrue(error is CryptoFailure.InvalidArgument)
      assertEquals("decapsulationKeyFromSeed: the seed is not 32 bytes", error.message)
    }
  }

  @Test
  fun refusesAnEncapsulationThatIsNot1120Bytes() {
    val key = XWingKey.generate()
    for (size in listOf(0, 1119, 1121)) {
      assertThrows("$size bytes") { key.decapsulate(ByteArray(size)) }
    }
    key.release()
  }

  @Test
  fun generatesFreshKeysThatPassTheCheck() {
    val first = XWingKey.generate()
    val second = XWingKey.generate()
    assertEquals(XWingKey.PUBLIC_KEY_SIZE, first.publicKey.size)
    assertFalse(first.publicKey.contentEquals(second.publicKey))
    assertTrue(XWingKey.checkEncapsulationKey(first.publicKey))
    first.release()
    second.release()
  }

  @Test
  fun refusesAKeyOfTheWrongLength() {
    val publicKey = vectorPublicKey()
    val keys = listOf(publicKey.copyOf(publicKey.size - 1), publicKey + ByteArray(1), ByteArray(0))
    for (key in keys) {
      assertFalse(XWingKey.checkEncapsulationKey(key))
    }
    assertFalse(XWingKey.checkEncapsulationKey(ByteArray(XWingKey.PUBLIC_KEY_SIZE)))
  }

  /** [publicKey] with ML-KEM coefficient [index] (0 to 767) set to [value], 12 bits each. */
  private fun withCoefficient(publicKey: ByteArray, index: Int, value: Int): ByteArray {
    val key = publicKey.copyOf()
    val offset = 3 * (index shr 1)
    if (index % 2 == 0) {
      key[offset] = (value and 0xff).toByte()
      key[offset + 1] = (key[offset + 1].toInt() and 0xf0 or (value shr 8)).toByte()
    } else {
      key[offset + 1] = (key[offset + 1].toInt() and 0x0f or ((value and 0x0f) shl 4)).toByte()
      key[offset + 2] = (value shr 4).toByte()
    }
    return key
  }

  @Test
  fun refusesAnMlkemCoefficientOfQOrMoreAndTakesQMinusOne() {
    val publicKey = vectorPublicKey()
    for (index in listOf(0, 1, 766, 767)) {
      assertFalse("$index", XWingKey.checkEncapsulationKey(withCoefficient(publicKey, index, 3329)))
      assertFalse("$index", XWingKey.checkEncapsulationKey(withCoefficient(publicKey, index, 4095)))
      assertTrue("$index", XWingKey.checkEncapsulationKey(withCoefficient(publicKey, index, 3328)))
    }
  }

  @Test
  fun refusesAnX25519KeyOfSmallOrder() {
    val publicKey = vectorPublicKey()
    /** A u below 256 as 32 little-endian bytes. */
    fun littleEndian(low: Int) = ByteArray(32).also { it[0] = low.toByte() }
    val p = ByteArray(32) { 0xff.toByte() }.also { it[0] = 0xed.toByte(); it[31] = 0x7f }
    val points =
      listOf(
        "u = 0" to littleEndian(0),
        "u = 1" to littleEndian(1),
        "u = p - 1" to p.copyOf().also { it[0] = 0xec.toByte() },
        "u = p" to p,
        "u = p + 1" to p.copyOf().also { it[0] = 0xee.toByte() },
        "order 8, first" to
          hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        "order 8, second" to
          hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
      )
    for ((name, u) in points) {
      assertFalse(name, XWingKey.checkEncapsulationKey(publicKey.copyOf(1184) + u))
    }
  }

  @Test
  fun releaseDropsTheKeySoEveryLaterUseThrows() {
    val key = XWingKey.fromSeed(base64(cases().first().get("seed")))
    val encapsulation = ByteArray(XWingKey.ENCAPSULATION_SIZE)
    key.release()
    key.release()
    val calls = listOf(
      { key.decapsulate(encapsulation) },
      { Hpke.setupRecipient(key, encapsulation, ByteArray(0)) }
    )
    for (call in calls) {
      val error = assertThrows("after release", call)
      assertTrue(error is CryptoFailure.Released)
      assertEquals("The X-Wing key is released", error.message)
    }
    assertEquals(XWingKey.PUBLIC_KEY_SIZE, key.publicKey.size)
  }
}
