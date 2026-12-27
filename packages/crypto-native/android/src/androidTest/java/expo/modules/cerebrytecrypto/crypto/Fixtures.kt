package expo.modules.cerebrytecrypto.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyInfo
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyFactory
import java.security.KeyStore
import java.util.Base64
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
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

/**
 * A signing key store in the test APK's own storage and Keystore, which deletes, once the test is
 * done, every key the test made through it or named with [track]. On a device it is the app's
 * store, which takes only keys in secure hardware. On an emulator, whose Keystore may hold every
 * key in software, it takes those too, through a policy only the tests have, so the signing code
 * is tested there; SigningKeyTest reports which the emulator had.
 */
class TestSigningKeys {
  val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
  val store =
    if (ON_EMULATOR) SigningKeyStore(context, EVERY_LEVEL) else SigningKeyStore(context)
  private val ids = mutableListOf<String>()

  fun generate(): SigningKey = store.generate().also { ids += it.id }

  /** A fresh id, deleted once the test is done. */
  fun track(id: String = freshId()): String = id.also { ids += it }

  val directory = File(context.noBackupFilesDir, SigningKeyStore.DIRECTORY)

  fun recordFile(id: String) = File(directory, id)

  /** Deletes every key made or named. */
  fun deleteAll() {
    for (id in ids) store.delete(id)
  }

  companion object {
    /** Whether the tests run on the Android emulator, whose hardware is "ranchu". */
    val ON_EMULATOR = Build.HARDWARE == "ranchu" || Build.HARDWARE == "goldfish"

    /** Every level the Keystore names, software included: for an emulator's store alone. */
    private val EVERY_LEVEL = KeystorePolicy { true }

    fun freshId(): String =
      SecureRandomBytes.bytes(16.0).joinToString("") {
        (it.toInt() and 0xff).toString(16).padStart(2, '0')
      }

    /** The Android Keystore, loaded. */
    fun keyStore(): KeyStore = KeyStore.getInstance(SigningKeyStore.PROVIDER).apply { load(null) }

    /** What the Keystore says of the key under [alias]. */
    fun keyInfo(alias: String): KeyInfo {
      val key = keyStore().getKey(alias, null)
      return if (key is SecretKey) {
        SecretKeyFactory.getInstance(key.algorithm, SigningKeyStore.PROVIDER)
          .getKeySpec(key, KeyInfo::class.java) as KeyInfo
      } else {
        KeyFactory.getInstance(key.algorithm, SigningKeyStore.PROVIDER)
          .getKeySpec(key, KeyInfo::class.java)
      }
    }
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
