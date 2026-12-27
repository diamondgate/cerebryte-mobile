package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * HPKE against what the engine sealed with CryptoKit (sealed-box.json and session.json), and round
 * trips, the sequence rules and release.
 */
@RunWith(AndroidJUnit4::class)
class HpkeTest {
  // The engine's sealed boxes

  /** The box layout of docs/spec/sealed-box.md, read far enough to open it. */
  private class Box(bytes: ByteArray) {
    class Recipient(
      val id: ByteArray,
      val prekeyId: ByteArray,
      val encapsulation: ByteArray,
      val wrappedKey: ByteArray
    )

    val recipients: List<Recipient>
    val header: ByteArray
    val content: ByteArray

    init {
      val reader = Reader(bytes)
      reader.read(4) // version and suite
      recipients =
        List(reader.byte()) {
          val id = reader.read(reader.byte())
          Recipient(id, reader.read(16), reader.long(), reader.long())
        }
      header = bytes.copyOf(reader.offset)
      content = reader.long()
      assertTrue(reader.atEnd)
    }
  }

  /** The payload of the box [name] opened as [recipient], or null if the wrap does not open. */
  private fun openBox(name: String, recipient: String): ByteArray? {
    val vectors = Fixtures.engine("sealed-box.json")
    val opener = vectors.getJSONObject("opener")
    val binding = hex(opener.get("binding_encoding"))
    val prekeys = opener.getJSONArray("prekeys").objects()
    val prekey = prekeys.first { it.getString("node") == recipient }
    val seed = base64(prekey.get("seed"))
    val box = Box(base64(vectors.getJSONObject("objects").get(name)))
    val entry = box.recipients.first { it.id.contentEquals(recipient.toByteArray()) }
    val wrapContext = binding + byteArrayOf(entry.id.size.toByte()) + entry.id + entry.prekeyId

    return withSeed(seed) { key ->
      val context = Hpke.setupRecipient(key, entry.encapsulation, wrapContext)
      val contentKey = context.open(entry.wrappedKey, wrapContext)
      context.release()
      contentKey?.let {
        val plaintext =
          AesGcm.open(
            it,
            box.content.copyOf(12),
            box.content.copyOfRange(12, box.content.size),
            binding + Hashes.sha256(box.header)
          )
        val reader = Reader(plaintext)
        reader.read(bigEndian(reader.read(4)))
      }
    }
  }

  @Test
  fun opensTheEngineSealedBoxes() {
    val payload =
      base64("eyJ0YXNrIjp7ImV4aXRfY29kZSI6MCwia2luZCI6ImRpYWdub3N0aWMiLCJydW5fc2Vjb25kcyI6NX19")
    assertArrayEquals(payload, openBox("single", "node-00"))
    assertArrayEquals(payload, openBox("pair-second", "node-01"))
    assertArrayEquals(payload, openBox("sixteen-first", "node-00"))
  }

  @Test
  fun opensNothingOfAFlippedWrap() {
    assertNull(openBox("wrap-flipped", "node-00"))
  }

  // The engine's session frames

  private class Frame(bytes: ByteArray, finish: Boolean) {
    val header: ByteArray
    val encapsulation: ByteArray?
    val ciphertext: ByteArray

    init {
      val reader = Reader(bytes)
      header = reader.read(23)
      encapsulation = if (finish) reader.long() else null
      ciphertext = reader.long()
      assertTrue(reader.atEnd)
    }
  }

  private class SessionFrames(
    val objects: org.json.JSONObject,
    val info: ByteArray,
    val seed: ByteArray
  ) {
    fun frame(name: String, finish: Boolean = false) = Frame(base64(objects.get(name)), finish)
  }

  private fun sessionFrames(): SessionFrames {
    val vectors = Fixtures.engine("session.json")
    return SessionFrames(
      vectors.getJSONObject("objects"),
      hex(vectors.getJSONObject("handshake").get("i2r_info")),
      base64(vectors.get("kr_seed"))
    )
  }

  @Test
  fun opensTheEngineSessionFramesAndAWrongSequenceLeavesTheContextAsItWas() {
    val frames = sessionFrames()
    val finish = frames.frame("finish", finish = true)
    val first = frames.frame("request-1")
    val second = frames.frame("request-2")
    withSeed(frames.seed) { key ->
      val context = Hpke.setupRecipient(key, finish.encapsulation!!, frames.info)

      // Sealed at sequence numbers 1 and 2, so nothing opens at 0 and the context stays at 0.
      assertNull(context.open(first.ciphertext, first.header))
      assertNull(context.open(second.ciphertext, second.header))
      assertNull(context.open(finish.ciphertext.copyOf(finish.ciphertext.size - 1), finish.header))
      assertNull(context.open(ByteArray(15), finish.header))
      assertNotNull(context.open(finish.ciphertext, finish.header))
      // The same frame again is at the wrong sequence number now.
      assertNull(context.open(finish.ciphertext, finish.header))
      assertNull(context.open(first.ciphertext, second.header))
      assertNotNull(context.open(first.ciphertext, first.header))
      assertNotNull(context.open(second.ciphertext, second.header))
      context.release()
    }
  }

  @Test
  fun opensNothingOfAFlippedFinish() {
    val frames = sessionFrames()
    val flipped = frames.frame("finish-flipped", finish = true)
    withSeed(frames.seed) { key ->
      val context = Hpke.setupRecipient(key, flipped.encapsulation!!, frames.info)
      assertNull(context.open(flipped.ciphertext, flipped.header))
      context.release()
    }
  }

  @Test
  fun refusesAnEncapsulationWhoseX25519PartIsOfLowOrder() {
    val frames = sessionFrames()
    val refused = frames.frame("finish-encapsulation-refused", finish = true)
    val encapsulation = refused.encapsulation!!
    assertArrayEquals(ByteArray(XWingKey.ENCAPSULATION_SIZE), encapsulation)
    withSeed(frames.seed) { key ->
      assertThrows("low order") { Hpke.setupRecipient(key, encapsulation, frames.info) }
    }
  }

  // Round trips

  private val info = "cerebryte/test/info".toByteArray()
  private val aad = "aad".toByteArray()

  private fun <Result> pair(body: (HpkeSenderContext, HpkeRecipientContext) -> Result): Result =
    withKey { key ->
      val sender = Hpke.setupSender(key.publicKey, info)
      val recipient = Hpke.setupRecipient(key, sender.encapsulation, info)
      try {
        body(sender, recipient)
      } finally {
        sender.release()
        recipient.release()
      }
    }

  private fun <Result> withKey(body: (XWingKey) -> Result): Result {
    val key = XWingKey.generate()
    try {
      return body(key)
    } finally {
      key.release()
    }
  }

  @Test
  fun opensWhatItSealsInOrder() = pair { sender, recipient ->
    assertEquals(XWingKey.ENCAPSULATION_SIZE, sender.encapsulation.size)
    val messages = List(4) { "message $it".toByteArray() }
    val ciphertexts = messages.map { sender.seal(it, aad) }
    assertEquals(messages[0].size + 16, ciphertexts[0].size)
    assertNull(recipient.open(ciphertexts[1], aad))
    assertNull(recipient.open(ciphertexts[0], "other".toByteArray()))
    for ((message, ciphertext) in messages.zip(ciphertexts)) {
      assertArrayEquals(message, recipient.open(ciphertext, aad))
    }
  }

  @Test
  fun sealsAndOpensEmptyMessages() = pair { sender, recipient ->
    val ciphertext = sender.seal(ByteArray(0), ByteArray(0))
    assertEquals(16, ciphertext.size)
    assertArrayEquals(ByteArray(0), recipient.open(ciphertext, ByteArray(0)))
  }

  @Test
  fun opensNothingUnderAnotherInfo() = withKey { key ->
    val sender = Hpke.setupSender(key.publicKey, info)
    val recipient = Hpke.setupRecipient(key, sender.encapsulation, "other".toByteArray())
    assertNull(recipient.open(sender.seal(byteArrayOf(1), ByteArray(0)), ByteArray(0)))
    sender.release()
    recipient.release()
  }

  @Test
  fun encapsulatesFreshlyEachTime() = withKey { key ->
    val first = Hpke.setupSender(key.publicKey, info)
    val second = Hpke.setupSender(key.publicKey, info)
    assertFalse(first.encapsulation.contentEquals(second.encapsulation))
    first.release()
    second.release()
  }

  @Test
  fun setsUpNoSenderToAKeyThatFailsTheCheck() = withKey { key ->
    val publicKey = key.publicKey
    val keys = listOf(
      ByteArray(0),
      publicKey.copyOf(publicKey.size - 1),
      ByteArray(XWingKey.PUBLIC_KEY_SIZE)
    )
    for (bad in keys) {
      val error = assertThrows("${bad.size} bytes") { Hpke.setupSender(bad, info) }
      assertEquals("setupSender: not a key HPKE will encapsulate to", error.message)
    }
  }

  @Test
  fun refusesAnEncapsulationThatIsNot1120Bytes() = withKey { key ->
    for (size in listOf(0, 1119, 1121)) {
      assertThrows("$size bytes") { Hpke.setupRecipient(key, ByteArray(size), info) }
    }
  }

  /**
   * The native lock: seals from many threads at once each take their own sequence number, so every
   * ciphertext opens exactly once, in some order.
   */
  @Test
  fun sealsFromManyThreadsTakeOneSequenceNumberEach() = pair { sender, recipient ->
    val count = 64
    val sealed = Collections.synchronizedList(mutableListOf<ByteArray>())
    val start = CountDownLatch(1)
    val pool = Executors.newFixedThreadPool(8)
    repeat(count) { index ->
      pool.execute {
        start.await()
        sealed += sender.seal(byteArrayOf(index.toByte()), ByteArray(0))
      }
    }
    start.countDown()
    pool.shutdown()
    assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS))
    val remaining = sealed.toMutableList()
    assertEquals(count, remaining.size)
    var opened = 0
    while (remaining.isNotEmpty()) {
      val next = remaining.indexOfFirst { recipient.open(it, ByteArray(0)) != null }
      assertTrue("no ciphertext opens at the next sequence number", next >= 0)
      remaining.removeAt(next)
      opened++
    }
    assertEquals(count, opened)
  }

  // Release

  @Test
  fun releaseDropsEachContextSoEveryLaterCallThrows() = pair { sender, recipient ->
    val ciphertext = sender.seal(byteArrayOf(1), ByteArray(0))
    sender.release()
    sender.release()
    val sealError = assertThrows("seal") { sender.seal(byteArrayOf(2), ByteArray(0)) }
    assertTrue(sealError is CryptoFailure.Released)
    assertEquals("The HPKE context is released", sealError.message)
    recipient.release()
    recipient.release()
    val openError = assertThrows("open") { recipient.open(ciphertext, ByteArray(0)) }
    assertTrue(openError is CryptoFailure.Released)
    assertEquals("The HPKE context is released", openError.message)
  }

  @Test
  fun aContextOutlivesTheReleaseOfItsKey() {
    val key = XWingKey.generate()
    val sender = Hpke.setupSender(key.publicKey, info)
    val recipient = Hpke.setupRecipient(key, sender.encapsulation, info)
    key.release()
    val ciphertext = sender.seal(byteArrayOf(1), ByteArray(0))
    assertArrayEquals(byteArrayOf(1), recipient.open(ciphertext, ByteArray(0)))
    sender.release()
    recipient.release()
  }
}
