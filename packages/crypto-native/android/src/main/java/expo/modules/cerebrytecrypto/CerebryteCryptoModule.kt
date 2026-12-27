package expo.modules.cerebrytecrypto

import expo.modules.cerebrytecrypto.crypto.ElapsedClock
import expo.modules.cerebrytecrypto.crypto.Hashes
import expo.modules.cerebrytecrypto.crypto.SecureRandomBytes
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

/**
 * The Expo adapter: it maps JavaScript calls onto the crypto package and holds no logic. A
 * Uint8Array comes in as a ByteArray, and a ByteArray goes back as a new Uint8Array.
 */
class CerebryteCryptoModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("CerebryteCrypto")

    AsyncFunction("sha256") { data: ByteArray -> Hashes.sha256(data) }

    AsyncFunction("sha512") { data: ByteArray -> Hashes.sha512(data) }

    AsyncFunction("randomBytes") { length: Double -> SecureRandomBytes.bytes(length) }

    // Synchronous, as the session client reads its clock.
    Function("elapsedMilliseconds") { ElapsedClock.milliseconds() }
  }
}
