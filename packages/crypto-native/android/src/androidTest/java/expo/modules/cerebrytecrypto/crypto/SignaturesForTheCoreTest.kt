package expo.modules.cerebrytecrypto.crypto

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Signs with a fresh key and writes each signature, with its public key, message and context, to
 * the test run's additional output, which Gradle copies off the device. There
 * `scripts/native-signatures.test.mjs` checks each with the core's own verifier, the test
 * provider over Node's WebCrypto. The key is a throwaway, deleted once the test is done.
 */
@RunWith(AndroidJUnit4::class)
class SignaturesForTheCoreTest {
  private val keys = TestSigningKeys()

  @After fun deleteKeys() = keys.deleteAll()

  @Test
  fun writesSignaturesForTheCoresVerifier() {
    val directory = InstrumentationRegistry.getArguments().getString(OUTPUT_ARGUMENT)
    assertNotNull("the runner gave no $OUTPUT_ARGUMENT", directory)
    val key = keys.generate()
    val encoder = Base64.getEncoder()
    val contexts = listOf(ByteArray(0), byteArrayOf(7), ByteArray(255) { 0xc7.toByte() })
    val messages = listOf(ByteArray(0), "a signed object".toByteArray(Charsets.US_ASCII))
    val signatures = JSONArray()
    for (context in contexts) {
      for (message in messages) {
        val signature = key.sign(message, context)
        assertTrue(CompositeSignature.verify(key.publicKey, signature, message, context))
        signatures.put(
          JSONObject()
            .put("message", encoder.encodeToString(message))
            .put("context", encoder.encodeToString(context))
            .put("signature", encoder.encodeToString(signature))
        )
      }
    }
    val output =
      JSONObject()
        .put("publicKey", encoder.encodeToString(key.publicKey))
        .put(
          "keystore",
          JSONObject()
            .put("ecdsa", key.protection.ecdsa.name)
            .put("seedWrap", key.protection.seedWrap.name)
        )
        .put("signatures", signatures)
    File(directory!!).mkdirs()
    File(directory, OUTPUT_FILE).writeText(output.toString())
  }

  companion object {
    /** The instrumentation argument the Android Gradle plugin names its output directory in. */
    const val OUTPUT_ARGUMENT = "additionalTestOutputDir"
    const val OUTPUT_FILE = "native-signatures.json"
  }
}
