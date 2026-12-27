package expo.modules.cerebrytecrypto.crypto

import androidx.test.platform.app.InstrumentationRegistry
import java.io.FileNotFoundException
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert
import org.junit.Assert.fail

/**
 * The test APK's assets: the engine's vectors from spec/engine, pinned by spec/engine/PIN.json, and
 * the provider transcript `npm run vectors:native` writes, which is not checked in.
 */
object Fixtures {
  const val TRANSCRIPT = "provider-transcript.json"

  /** A JSON object from spec/engine. */
  fun engine(name: String): JSONObject = JSONObject(read(name))

  /** The transcript; fails the test, rather than skipping it, where it is missing. */
  fun transcript(): JSONObject =
    try {
      JSONObject(read(TRANSCRIPT))
    } catch (missing: FileNotFoundException) {
      fail("$TRANSCRIPT is missing: run npm run vectors:native from the repository root")
      throw missing
    }

  private fun read(name: String): String =
    InstrumentationRegistry.getInstrumentation().context.assets.open(name).use {
      it.readBytes().toString(Charsets.UTF_8)
    }
}

/** Standard base64, as the vectors and the transcript give bytes. */
fun base64(text: Any?): ByteArray = Base64.getDecoder().decode(text as String)

/** Lowercase hex, as some vector fields give bytes. */
fun hex(text: Any?): ByteArray {
  val digits = text as String
  require(digits.length % 2 == 0 && digits.all { it in '0'..'9' || it in 'a'..'f' }) { "not hex" }
  return ByteArray(digits.length / 2) { digits.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}

/** The refusal [call] throws; fails the test, named [name], if it returns or throws otherwise. */
fun assertThrows(name: String, call: () -> Any?): CryptoFailure =
  Assert.assertThrows(name, CryptoFailure::class.java) { call() }

/** The X-Wing key of [seed], released once [body] is done with it. */
fun <Result> withSeed(seed: ByteArray, body: (XWingKey) -> Result): Result {
  val key = XWingKey.fromSeed(seed)
  try {
    return body(key)
  } finally {
    key.release()
  }
}

/** [bytes] as a big-endian unsigned number. */
fun bigEndian(bytes: ByteArray): Int =
  bytes.fold(0) { value, byte -> value shl 8 or (byte.toInt() and 0xff) }

/** A copy of [bytes] with the low bit of byte [index] flipped. */
fun flipped(bytes: ByteArray, index: Int): ByteArray =
  bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }

/** The objects of a JSON array. */
fun JSONArray.objects(): List<JSONObject> = List(length()) { getJSONObject(it) }

/** Big-endian reads that throw when the bytes run out. */
class Reader(private val bytes: ByteArray) {
  var offset = 0
    private set

  val atEnd: Boolean
    get() = offset == bytes.size

  fun read(count: Int): ByteArray {
    require(count >= 0 && count <= bytes.size - offset) { "short read" }
    return bytes.copyOfRange(offset, offset + count).also { offset += count }
  }

  fun byte(): Int = read(1)[0].toInt() and 0xff

  /** u32 length, then the bytes. */
  fun long(): ByteArray = read(bigEndian(read(4)))
}
