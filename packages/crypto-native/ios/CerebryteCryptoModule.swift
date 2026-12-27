import ExpoModulesCore

/// The Expo adapter: it maps JavaScript calls onto CerebryteCryptoCore and holds no logic.
/// A Uint8Array comes in as Data, and Data goes back as a new Uint8Array.
public class CerebryteCryptoModule: Module {
  public func definition() -> ModuleDefinition {
    Name("CerebryteCrypto")

    AsyncFunction("sha256") { (data: Data) -> Data in
      Hashes.sha256(data)
    }

    AsyncFunction("sha512") { (data: Data) -> Data in
      Hashes.sha512(data)
    }

    AsyncFunction("randomBytes") { (length: Double) throws -> Data in
      try SecureRandom.bytes(length: length)
    }

    // Synchronous, as the session client reads its clock.
    Function("elapsedMilliseconds") { () -> Double in
      ElapsedClock.milliseconds()
    }

    // The Secure Enclave on a device, software keys on the simulator; stored in the Keychain.
    AsyncFunction("generateSigningKey") { () throws -> SigningKeyObject in
      SigningKeyObject(try SigningKey.generate())
    }

    AsyncFunction("loadSigningKey") { (id: String) throws -> SigningKeyObject in
      SigningKeyObject(try SigningKey.load(id: id))
    }

    AsyncFunction("deleteSigningKey") { (id: String) throws in
      try SigningKey.delete(id: id)
    }

    AsyncFunction("checkPublicKey") { (publicKey: Data) -> Bool in
      CompositeSignature.checkPublicKey(publicKey)
    }

    AsyncFunction("verify") {
      (publicKey: Data, signature: Data, message: Data, context: Data) -> Bool in
      CompositeSignature.verify(
        publicKey: publicKey, signature: signature, message: message, context: context)
    }

    AsyncFunction("checkEncapsulationKey") { (publicKey: Data) -> Bool in
      XWingKey.checkEncapsulationKey(publicKey)
    }

    AsyncFunction("generateDecapsulationKey") { () throws -> DecapsulationKeyObject in
      DecapsulationKeyObject(try XWingKey.generate())
    }

    AsyncFunction("setupSender") {
      (recipientPublicKey: Data, info: Data) throws -> HpkeSenderObject in
      HpkeSenderObject(try Hpke.setupSender(recipientPublicKey: recipientPublicKey, info: info))
    }

    AsyncFunction("setupRecipient") {
      (key: DecapsulationKeyObject, encapsulation: Data, info: Data) throws -> HpkeRecipientObject
      in
      HpkeRecipientObject(
        try Hpke.setupRecipient(key: key.key, encapsulation: encapsulation, info: info))
    }

    AsyncFunction("aesGcmSeal") {
      (key: Data, nonce: Data, plaintext: Data, additionalData: Data) throws -> Data in
      try AesGcm.seal(key: key, nonce: nonce, plaintext: plaintext, additionalData: additionalData)
    }

    AsyncFunction("aesGcmOpen") {
      (key: Data, nonce: Data, ciphertext: Data, additionalData: Data) throws -> Data in
      try AesGcm.open(
        key: key, nonce: nonce, ciphertext: ciphertext, additionalData: additionalData)
    }

    // The handle classes have no constructor, so JavaScript cannot make one: only the functions
    // above mint them. releaseAsync drops the key or context, and the adapter then calls Expo's
    // release() to detach the JavaScript object from it.
    Class(SigningKeyObject.self) {
      AsyncFunction("keyId") { (object: SigningKeyObject) -> String in
        object.key.id
      }

      AsyncFunction("publicKey") { (object: SigningKeyObject) -> Data in
        object.key.publicKey
      }

      // { mldsa, ecdsa }, each "hardware" or "software".
      AsyncFunction("protection") { (object: SigningKeyObject) -> [String: String] in
        object.key.protection.dictionary
      }

      AsyncFunction("sign") {
        (object: SigningKeyObject, message: Data, context: Data) throws -> Data in
        try object.key.sign(message: message, context: context)
      }

      AsyncFunction("releaseAsync") { (object: SigningKeyObject) in
        object.key.release()
      }
    }

    Class(DecapsulationKeyObject.self) {
      AsyncFunction("publicKey") { (object: DecapsulationKeyObject) -> Data in
        object.key.publicKey
      }

      AsyncFunction("releaseAsync") { (object: DecapsulationKeyObject) in
        object.key.release()
      }
    }

    Class(HpkeSenderObject.self) {
      AsyncFunction("encapsulation") { (object: HpkeSenderObject) -> Data in
        object.context.encapsulation
      }

      AsyncFunction("seal") {
        (object: HpkeSenderObject, additionalData: Data, plaintext: Data) throws -> Data in
        try object.context.seal(plaintext, authenticating: additionalData)
      }

      AsyncFunction("releaseAsync") { (object: HpkeSenderObject) in
        object.context.release()
      }
    }

    Class(HpkeRecipientObject.self) {
      // Nil, which JavaScript gets as null, for a ciphertext that does not open.
      AsyncFunction("open") {
        (object: HpkeRecipientObject, additionalData: Data, ciphertext: Data) throws -> Data? in
        try object.context.open(ciphertext, authenticating: additionalData)
      }

      AsyncFunction("releaseAsync") { (object: HpkeRecipientObject) in
        object.context.release()
      }
    }
  }
}

/// A composite signing key, held natively behind its lock; JavaScript holds only the handle.
final class SigningKeyObject: SharedObject, @unchecked Sendable {
  let key: SigningKey

  init(_ key: SigningKey) {
    self.key = key
  }
}

/// An X-Wing private key, held natively behind its lock; JavaScript holds only the handle.
final class DecapsulationKeyObject: SharedObject, @unchecked Sendable {
  let key: XWingKey

  init(_ key: XWingKey) {
    self.key = key
  }
}

/// An HPKE sending context, held natively behind its lock.
final class HpkeSenderObject: SharedObject, @unchecked Sendable {
  let context: HpkeSenderContext

  init(_ context: HpkeSenderContext) {
    self.context = context
  }
}

/// An HPKE receiving context, held natively behind its lock.
final class HpkeRecipientObject: SharedObject, @unchecked Sendable {
  let context: HpkeRecipientContext

  init(_ context: HpkeRecipientContext) {
    self.context = context
  }
}
