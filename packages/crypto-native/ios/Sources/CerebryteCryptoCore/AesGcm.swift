import CryptoKit
import Foundation

/// AES-256-GCM with a 32-byte key, a 12-byte nonce and a 16-byte tag, from CryptoKit.
enum AesGcm {
  static let keyCount = 32
  static let nonceCount = 12
  static let tagCount = 16

  /// The ciphertext, then the tag.
  static func seal(key: Data, nonce: Data, plaintext: Data, additionalData: Data) throws -> Data {
    let (symmetricKey, gcmNonce) = try parameters("aesGcmSeal", key: key, nonce: nonce)
    do {
      let box = try AES.GCM.seal(
        Data(plaintext), using: symmetricKey, nonce: gcmNonce, authenticating: Data(additionalData))
      return box.ciphertext + box.tag
    } catch {
      throw CryptoFailure.refused("aesGcmSeal")
    }
  }

  /// Reverses `seal`. Throws unless the tag authenticates.
  static func open(key: Data, nonce: Data, ciphertext: Data, additionalData: Data) throws -> Data {
    let (symmetricKey, gcmNonce) = try parameters("aesGcmOpen", key: key, nonce: nonce)
    let bytes = Data(ciphertext)
    guard bytes.count >= tagCount else {
      throw CryptoFailure.invalidArgument("aesGcmOpen: the ciphertext is shorter than the tag")
    }
    do {
      let box = try AES.GCM.SealedBox(
        nonce: gcmNonce, ciphertext: bytes.dropLast(tagCount), tag: bytes.suffix(tagCount))
      return try AES.GCM.open(box, using: symmetricKey, authenticating: Data(additionalData))
    } catch {
      throw CryptoFailure.refused("aesGcmOpen")
    }
  }

  private static func parameters(
    _ operation: String, key: Data, nonce: Data
  ) throws -> (SymmetricKey, AES.GCM.Nonce) {
    guard key.count == keyCount else {
      throw CryptoFailure.invalidArgument("\(operation): the key is not 32 bytes")
    }
    guard nonce.count == nonceCount, let gcmNonce = try? AES.GCM.Nonce(data: Data(nonce)) else {
      throw CryptoFailure.invalidArgument("\(operation): the nonce is not 12 bytes")
    }
    return (SymmetricKey(data: Data(key)), gcmNonce)
  }
}
