import CryptoKit
import Foundation
import Synchronization

/// An X-Wing (draft-connolly-cfrg-xwing-kem-06) private key in memory. Secure hardware holds no
/// X25519 key, so it is a software CryptoKit key, as the engine's prekeys are.
///
/// Release drops the key. CryptoKit offers no way to zero its key storage, so release erases what
/// the platform allows: once nothing refers to the CryptoKit key, CryptoKit frees it.
final class XWingKey: Sendable {
  static let seedCount = 32
  /// ML-KEM-768's 1184-byte encapsulation key, then the 32-byte X25519 public key.
  static let publicKeyCount = 1216
  /// ML-KEM-768's 1088-byte ciphertext, then the 32-byte X25519 ephemeral public key.
  static let encapsulationCount = 1120

  /// The 1216-byte public key. Public, so it outlives release.
  let publicKey: Data
  private let privateKey: Mutex<XWingMLKEM768X25519.PrivateKey?>

  private init(_ key: XWingMLKEM768X25519.PrivateKey) {
    publicKey = key.publicKey.rawRepresentation
    privateKey = Mutex(key)
  }

  /// A fresh key from the system's secure random source.
  static func generate() throws -> XWingKey {
    do {
      return XWingKey(try XWingMLKEM768X25519.PrivateKey.generate())
    } catch {
      throw CryptoFailure.refused("generateDecapsulationKey")
    }
  }

  /// The key whose private key is the 32-byte `seed`, X-Wing's own private key encoding (not HPKE
  /// DeriveKeyPair input). For the engine's vectors only: production keys are generated.
  static func fromSeed(_ seed: Data) throws -> XWingKey {
    guard seed.count == seedCount else {
      throw CryptoFailure.invalidArgument("decapsulationKeyFromSeed: the seed is not 32 bytes")
    }
    do {
      return XWingKey(
        try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(seed), publicKey: nil))
    } catch {
      throw CryptoFailure.refused("decapsulationKeyFromSeed")
    }
  }

  /// X-Wing's own Decapsulate: the 32-byte shared secret for a 1120-byte `encapsulation`. ML-KEM
  /// rejects implicitly, so a ciphertext made for another key gives another secret.
  func decapsulate(_ encapsulation: Data) throws -> Data {
    guard encapsulation.count == Self.encapsulationCount else {
      throw CryptoFailure.invalidArgument("decapsulate: the encapsulation is not 1120 bytes")
    }
    return try withPrivateKey("decapsulate") { key in
      let secret = try key.decapsulate(Data(encapsulation))
      return secret.withUnsafeBytes { Data($0) }
    }
  }

  /// Runs `body` with the private key, under the key's lock, so a release waits for it. Throws
  /// once the key is released, and maps CryptoKit's errors to a refusal of `operation`.
  func withPrivateKey<Result>(
    _ operation: String, _ body: (XWingMLKEM768X25519.PrivateKey) throws -> Result
  ) throws -> Result {
    try privateKey.withLock { key in
      guard let key else { throw CryptoFailure.released("The X-Wing key") }
      do {
        return try body(key)
      } catch let failure as CryptoFailure {
        throw failure
      } catch {
        throw CryptoFailure.refused(operation)
      }
    }
  }

  /// Drops the private key, so every later use throws. Idempotent.
  func release() {
    privateKey.withLock { $0 = nil }
  }

  /// Whether HPKE will encapsulate to `publicKey`, as the engine checks a prekey: 1216 bytes that
  /// parse and re-encode to exactly the bytes given, and an HPKE sender to them sets up. CryptoKit
  /// applies the KEM's key checks there, not when the key is parsed. Never throws.
  static func checkEncapsulationKey(_ publicKey: Data) -> Bool {
    encapsulationKey(Data(publicKey)) != nil
  }

  /// The parsed key, or nil unless `checkEncapsulationKey` holds.
  static func encapsulationKey(_ bytes: Data) -> XWingMLKEM768X25519.PublicKey? {
    guard bytes.count == publicKeyCount,
      let parsed = try? XWingMLKEM768X25519.PublicKey(rawRepresentation: bytes),
      parsed.rawRepresentation == bytes,
      (try? HPKE.Sender(recipientKey: parsed, ciphersuite: Hpke.ciphersuite, info: Data())) != nil
    else { return nil }
    return parsed
  }
}
