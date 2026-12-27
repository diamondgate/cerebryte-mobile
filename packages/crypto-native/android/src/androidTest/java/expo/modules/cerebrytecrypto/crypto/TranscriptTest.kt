package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Replays provider-transcript.json: every call the core's tests made on the test providers with
 * fixed inputs, which BoringSSL must answer as they did. `npm run vectors:native` writes it; a
 * missing transcript fails rather than skips, so CI cannot pass without replaying it, and so does
 * one cut short: each outcome below has a floor, and every entry must make a comparison. The floors
 * are the iOS tests' own.
 */
@RunWith(AndroidJUnit4::class)
class TranscriptTest {
  companion object {
    /** The methods the transcript must hold at least one entry of. */
    private val METHODS =
      setOf(
        "verify", "checkPublicKey", "checkEncapsulationKey", "sha256", "sha512", "aesGcmOpen",
        "decapsulationKeyFromSeed", "decapsulate", "setupRecipient",
      )

    /**
     * The fewest comparisons of each outcome, and of entries, the transcript must give: the counts
     * it gave when these were set. A change to the core's tests that lowers one needs a reason.
     */
    private val FLOORS =
      mapOf(
        "verify true" to 64, "verify false" to 60, "checkPublicKey false" to 11,
        "checkEncapsulationKey false" to 21, "checkEncapsulationKey true" to 16,
        "aesGcmOpen rejects" to 4, "decapsulate bytes" to 10,
        "decapsulationKeyFromSeed rejects" to 4, "setupRecipient rejects" to 14, "open null" to 10,
        "open bytes" to 62,
      )
    private const val ENTRY_FLOOR = 467
  }

  /** Comparisons made, by "method outcome", the outcome being what the entry recorded. */
  private val compared = mutableMapOf<String, Int>()

  @Test
  fun boringSslAnswersEveryCallAsTheTestProvidersDid() {
    val entries = Fixtures.transcript().getJSONArray("entries").objects()
    val counts = mutableMapOf<String, Int>()
    var comparedEntries = 0
    for ((index, entry) in entries.withIndex()) {
      val method = entry.getString("method")
      val before = compared.values.sum()
      replay(method, entry, "entry $index, $method")
      if (compared.values.sum() > before) comparedEntries++
      counts.merge(method, 1, Int::plus)
    }
    assertEquals(METHODS, counts.keys)
    assertEquals("entries that made no comparison", entries.size, comparedEntries)
    assertTrue("entries: ${entries.size}", entries.size >= ENTRY_FLOOR)
    for ((outcome, floor) in FLOORS.toSortedMap()) {
      val count = compared[outcome] ?: 0
      assertTrue("$outcome: $count, below $floor", count >= floor)
    }
    val summary = compared.toSortedMap().map { (outcome, count) -> "$outcome $count" }
    println("Replayed ${entries.size} transcript entries: ${summary.joinToString(", ")}")
  }

  /** Counts one comparison of [method] against the recorded [outcome]. */
  private fun count(method: String, outcome: String) {
    compared.merge("$method $outcome", 1, Int::plus)
  }

  private fun replay(method: String, entry: JSONObject, name: String) {
    fun bytes(field: String) = base64(entry.get(field))
    fun expectBoolean(answer: Boolean) {
      val recorded = entry.getBoolean("result")
      assertEquals(name, recorded, answer)
      count(method, "$recorded")
    }
    when (method) {
      "verify" ->
        expectBoolean(
          CompositeSignature.verify(
            bytes("publicKey"), bytes("signature"), bytes("message"), bytes("context")
          )
        )
      "checkPublicKey" -> expectBoolean(CompositeSignature.checkPublicKey(bytes("publicKey")))
      "checkEncapsulationKey" -> expectBoolean(XWingKey.checkEncapsulationKey(bytes("publicKey")))
      "sha256" -> expect(entry, name) { Hashes.sha256(bytes("data")) }
      "sha512" -> expect(entry, name) { Hashes.sha512(bytes("data")) }
      "aesGcmOpen" ->
        expect(entry, name) {
          AesGcm.open(bytes("key"), bytes("nonce"), bytes("ciphertext"), bytes("additionalData"))
        }
      "decapsulationKeyFromSeed" -> expect(entry, name) { withSeed(bytes("seed")) { it.publicKey } }
      "decapsulate" ->
        expect(entry, name) {
          withSeed(bytes("seed")) { it.decapsulate(bytes("encapsulation")) }
        }
      "setupRecipient" -> replayRecipient(entry, name)
      else -> fail("$name: no replay for this method")
    }
  }

  /** Sets up the recipient, then runs its opens and releases in order, each as recorded. */
  private fun replayRecipient(entry: JSONObject, name: String) {
    withSeed(base64(entry.get("seed"))) { key ->
      val setUp = {
        Hpke.setupRecipient(key, base64(entry.get("encapsulation")), base64(entry.get("info")))
      }
      if (entry.optBoolean("rejects")) {
        assertThrows(name, setUp)
        return@withSeed count("setupRecipient", "rejects")
      }
      val context = setUp()
      count("setupRecipient", "set up")
      for ((index, step) in entry.getJSONArray("steps").objects().withIndex()) {
        val stepName = "$name, step $index"
        if (step.optBoolean("release")) {
          context.release()
          continue
        }
        val open = step.getJSONObject("open")
        val opening = {
          context.open(base64(open.get("ciphertext")), base64(open.get("additionalData")))
        }
        when {
          step.optBoolean("rejects") -> {
            assertThrows(stepName, opening)
            count("open", "rejects")
          }
          step.isNull("result") -> {
            assertNull(stepName, opening())
            count("open", "null")
          }
          else -> {
            assertArrayEquals(stepName, base64(step.get("result")), opening())
            count("open", "bytes")
          }
        }
      }
      context.release()
    }
  }

  /** Checks [call] gives the entry's bytes, or throws if the entry rejects. */
  private fun expect(entry: JSONObject, name: String, call: () -> ByteArray) {
    val method = entry.getString("method")
    if (entry.optBoolean("rejects")) {
      assertThrows(name, call)
      count(method, "rejects")
    } else {
      assertArrayEquals(name, base64(entry.get("result")), call())
      count(method, "bytes")
    }
  }
}
