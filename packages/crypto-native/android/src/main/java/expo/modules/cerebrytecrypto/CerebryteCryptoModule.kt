package expo.modules.cerebrytecrypto

import expo.modules.cerebrytecrypto.crypto.AesGcm
import expo.modules.cerebrytecrypto.crypto.CompositeSignature
import expo.modules.cerebrytecrypto.crypto.ElapsedClock
import expo.modules.cerebrytecrypto.crypto.Hashes
import expo.modules.cerebrytecrypto.crypto.Hpke
import expo.modules.cerebrytecrypto.crypto.HpkeRecipientContext
import expo.modules.cerebrytecrypto.crypto.HpkeSenderContext
import expo.modules.cerebrytecrypto.crypto.SecureRandomBytes
import expo.modules.cerebrytecrypto.crypto.SigningKey
import expo.modules.cerebrytecrypto.crypto.SigningKeyStore
import expo.modules.cerebrytecrypto.crypto.XWingKey
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.sharedobjects.SharedObject

/**
 * The Expo adapter: it maps JavaScript calls onto the crypto package and holds no logic. A
 * Uint8Array comes in as a ByteArray, and a ByteArray goes back as a new Uint8Array.
 */
class CerebryteCryptoModule : Module() {
  private val signingKeys by lazy {
    SigningKeyStore(appContext.reactContext ?: throw Exceptions.ReactContextLost())
  }

  override fun definition() = ModuleDefinition {
    Name("CerebryteCrypto")

    AsyncFunction("sha256") { data: ByteArray -> Hashes.sha256(data) }

    AsyncFunction("sha512") { data: ByteArray -> Hashes.sha512(data) }

    AsyncFunction("randomBytes") { length: Double -> SecureRandomBytes.bytes(length) }

    // Synchronous, as the session client reads its clock.
    Function("elapsedMilliseconds") { ElapsedClock.milliseconds() }

    // The Android Keystore, in StrongBox or the trusted execution environment, and BoringSSL.
    AsyncFunction("generateSigningKey") { SigningKeyObject(signingKeys.generate()) }

    AsyncFunction("loadSigningKey") { id: String -> SigningKeyObject(signingKeys.load(id)) }

    AsyncFunction("deleteSigningKey") { id: String -> signingKeys.delete(id) }

    AsyncFunction("checkPublicKey") { publicKey: ByteArray ->
      CompositeSignature.checkPublicKey(publicKey)
    }

    AsyncFunction("verify") {
      publicKey: ByteArray, signature: ByteArray, message: ByteArray, context: ByteArray ->
      CompositeSignature.verify(publicKey, signature, message, context)
    }

    AsyncFunction("checkEncapsulationKey") { publicKey: ByteArray ->
      XWingKey.checkEncapsulationKey(publicKey)
    }

    AsyncFunction("generateDecapsulationKey") { DecapsulationKeyObject(XWingKey.generate()) }

    AsyncFunction("setupSender") { recipientPublicKey: ByteArray, info: ByteArray ->
      HpkeSenderObject(Hpke.setupSender(recipientPublicKey, info))
    }

    AsyncFunction("setupRecipient") {
      key: DecapsulationKeyObject, encapsulation: ByteArray, info: ByteArray ->
      HpkeRecipientObject(Hpke.setupRecipient(key.key, encapsulation, info))
    }

    AsyncFunction("aesGcmSeal") {
      key: ByteArray, nonce: ByteArray, plaintext: ByteArray, additionalData: ByteArray ->
      AesGcm.seal(key, nonce, plaintext, additionalData)
    }

    AsyncFunction("aesGcmOpen") {
      key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, additionalData: ByteArray ->
      AesGcm.open(key, nonce, ciphertext, additionalData)
    }

    // The handle classes have no constructor, so JavaScript cannot make one: only the functions
    // above mint them. releaseAsync frees the key or context, and the adapter then calls Expo's
    // release() to detach the JavaScript object from it.
    Class(SigningKeyObject::class) {
      AsyncFunction("keyId") { handle: SigningKeyObject -> handle.key.id }

      AsyncFunction("publicKey") { handle: SigningKeyObject -> handle.key.publicKey }

      // { mldsa, ecdsa }, each "hardware" or "software".
      AsyncFunction("protection") { handle: SigningKeyObject -> handle.key.protection.report }

      AsyncFunction("sign") { handle: SigningKeyObject, message: ByteArray, context: ByteArray ->
        handle.key.sign(message, context)
      }

      AsyncFunction("releaseAsync") { handle: SigningKeyObject -> handle.key.release() }
    }

    Class(DecapsulationKeyObject::class) {
      AsyncFunction("publicKey") { handle: DecapsulationKeyObject -> handle.key.publicKey }

      AsyncFunction("releaseAsync") { handle: DecapsulationKeyObject -> handle.key.release() }
    }

    Class(HpkeSenderObject::class) {
      AsyncFunction("encapsulation") { handle: HpkeSenderObject -> handle.context.encapsulation }

      AsyncFunction("seal") {
        handle: HpkeSenderObject, additionalData: ByteArray, plaintext: ByteArray ->
        handle.context.seal(plaintext, additionalData)
      }

      AsyncFunction("releaseAsync") { handle: HpkeSenderObject -> handle.context.release() }
    }

    Class(HpkeRecipientObject::class) {
      // Null for a ciphertext that does not open.
      AsyncFunction("open") {
        handle: HpkeRecipientObject, additionalData: ByteArray, ciphertext: ByteArray ->
        handle.context.open(ciphertext, additionalData)
      }

      AsyncFunction("releaseAsync") { handle: HpkeRecipientObject -> handle.context.release() }
    }
  }
}

// Each handle also frees its key or context when Expo releases it, as the adapter's release() or
// the garbage collector does, so a handle JavaScript drops does not keep its key. Release is
// idempotent.

/** A composite signing key, held natively behind its lock; JavaScript holds only the handle. */
class SigningKeyObject(val key: SigningKey) : SharedObject() {
  override fun sharedObjectDidRelease() = key.release()
}

/** An X-Wing private key, held natively behind its lock; JavaScript holds only the handle. */
class DecapsulationKeyObject(val key: XWingKey) : SharedObject() {
  override fun sharedObjectDidRelease() = key.release()
}

/** An HPKE sending context, held natively behind its lock. */
class HpkeSenderObject(val context: HpkeSenderContext) : SharedObject() {
  override fun sharedObjectDidRelease() = context.release()
}

/** An HPKE receiving context, held natively behind its lock. */
class HpkeRecipientObject(val context: HpkeRecipientContext) : SharedObject() {
  override fun sharedObjectDidRelease() = context.release()
}
