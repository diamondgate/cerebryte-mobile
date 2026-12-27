import CryptoKit
import Foundation
import Synchronization

/// Where each half of a signing key is held.
enum KeyProtection: String, Sendable {
  /// In secure hardware, the Secure Enclave: the private key never leaves it.
  case hardware
  /// In this process's memory.
  case software
}

/// Where the ML-DSA-65 half and the ECDSA P-256 half of a signing key are held.
struct SigningKeyProtection: Equatable, Sendable {
  let mldsa: KeyProtection
  let ecdsa: KeyProtection

  /// As JavaScript gets it: `{ mldsa, ecdsa }`, each "hardware" or "software".
  var dictionary: [String: String] { ["mldsa": mldsa.rawValue, "ecdsa": ecdsa.rawValue] }
}

/// The two private halves of a composite signing key, wherever the platform holds them, and the
/// blobs that persist them. A build holds exactly one kind: `PlatformSigners`.
protocol ComponentSigners: Sendable {
  /// Starts the stored record, so a build reloads only the kind of key it writes.
  static var recordTag: Data { get }
  static var protection: SigningKeyProtection { get }

  /// Both halves fresh; RFC 10073 §3.1 forbids reusing component key material. Throws rather
  /// than make a key held anywhere weaker.
  static func generate() throws -> Self

  /// The key whose blobs these are. Only blobs the store has checked are passed in.
  init(mldsaBlob: Data, ecdsaBlob: Data) throws

  var mldsaBlob: Data { get }
  var ecdsaBlob: Data { get }
  var mldsaPublicKey: MLDSA65.PublicKey { get }
  var ecdsaPublicKey: P256.Signing.PublicKey { get }

  /// ML-DSA-65 over `representative`, bound to the ML-DSA `context`.
  func mldsaSignature(for representative: Data, context: Data) throws -> Data
  /// ECDSA P-256 with SHA-256 over `representative`.
  func ecdsaSignature(for representative: Data) throws -> P256.Signing.ECDSASignature
}

// The Secure Enclave on a device. The software key exists only in a simulator build, where there
// is no Secure Enclave; a device build has no software signer to fall back to.
#if targetEnvironment(simulator)
  typealias PlatformSigners = SimulatorSigners
#else
  typealias PlatformSigners = SecureEnclaveSigners
#endif

/// An RFC 10073 MLDSA65-ECDSA-P256-SHA512 signing key, stored in the Keychain under its id and
/// held here behind a lock. Ported from the engine's composite signing keys.
///
/// Release drops the key from memory, and the stored key stays; delete removes the stored key.
/// CryptoKit offers no way to zero key storage, so release erases what the platform allows: once
/// nothing refers to the CryptoKit key, CryptoKit frees it.
final class SigningKey: Sendable {
  /// The id: 16 random bytes, as 32 lowercase hex digits.
  let id: String
  /// The 2017-byte composite public key: the ML-DSA-65 key, then the uncompressed P-256 point.
  let publicKey: Data
  let protection: SigningKeyProtection
  private let signers: Mutex<(any ComponentSigners)?>

  /// The key `signers` hold, under `id`. Stores nothing: `generate` stores what it makes.
  init(id: String, signers: some ComponentSigners) throws {
    let publicKey =
      signers.mldsaPublicKey.rawRepresentation + signers.ecdsaPublicKey.x963Representation
    // Only a key whose public key `verify` takes is a key at all.
    guard CompositeSignature.checkPublicKey(publicKey) else {
      throw CryptoFailure.refused("the signing key's public key")
    }
    self.id = id
    self.publicKey = publicKey
    protection = type(of: signers).protection
    self.signers = Mutex(signers)
  }

  /// Makes a key held where the platform keeps keys safest, under a fresh id, and stores it.
  static func generate() throws -> SigningKey {
    let signers = try PlatformSigners.generate()
    let key = try SigningKey(id: try newId(), signers: signers)
    let record = SigningKeyRecord.encode(
      tag: PlatformSigners.recordTag, mldsaBlob: signers.mldsaBlob, ecdsaBlob: signers.ecdsaBlob,
      publicKey: key.publicKey)
    guard let record else { throw CryptoFailure.refused("generateSigningKey") }
    try SigningKeyStore.add(id: key.id, record: record)
    return key
  }

  /// The stored key under `id`. Throws if there is none, or if what is stored there is not a key
  /// this build wrote: its tag, lengths and digest are checked before any blob reaches CryptoKit,
  /// which stops the process on some blobs that are not its own, and the key the blobs give must
  /// have the public key recorded beside them.
  static func load(id: String) throws -> SigningKey {
    try checkId(id, "loadSigningKey")
    guard let stored = try SigningKeyStore.read(id: id) else {
      throw CryptoFailure.notFound("loadSigningKey")
    }
    guard let key = decode(id: id, record: stored, as: PlatformSigners.self) else {
      throw CryptoFailure.unrecognized("loadSigningKey")
    }
    return key
  }

  /// The key a stored record of `Signers` holds, or nil unless it is one: the tag, every length
  /// and the digest are right, the blobs give a key, and that key has the recorded public key.
  static func decode<Signers: ComponentSigners>(
    id: String, record: Data, as _: Signers.Type
  ) -> SigningKey? {
    guard let parts = SigningKeyRecord.parse(record, tag: Signers.recordTag),
      let signers = try? Signers(mldsaBlob: parts.mldsaBlob, ecdsaBlob: parts.ecdsaBlob),
      let key = try? SigningKey(id: id, signers: signers),
      key.publicKey == parts.publicKey
    else { return nil }
    return key
  }

  /// Removes the stored key under `id`. Idempotent: resolves where there is none. A key already
  /// loaded signs until it is released.
  static func delete(id: String) throws {
    try checkId(id, "deleteSigningKey")
    try SigningKeyStore.delete(id: id)
  }

  /// RFC 10073 §3.2, as the engine signs: ML-DSA-65 over M' with the scheme's label as its
  /// context, then ECDSA P-256 with SHA-256 over M'. Returns the 3309-byte ML-DSA-65 signature
  /// followed by the DER ECDSA signature. Throws for a context over 255 bytes, and once released.
  func sign(message: Data, context: Data) throws -> Data {
    guard
      let representative = CompositeSignature.messageRepresentative(
        message: Data(message), context: Data(context))
    else { throw CryptoFailure.invalidArgument("sign: the context is over 255 bytes") }
    return try signers.withLock { signers in
      guard let signers else { throw CryptoFailure.released("The signing key") }
      do {
        let mldsa = try signers.mldsaSignature(
          for: representative, context: CompositeSignature.label)
        let ecdsa = try signers.ecdsaSignature(for: representative)
        guard mldsa.count == CompositeSignature.mldsaSignatureCount else {
          throw CryptoFailure.refused("sign")
        }
        return mldsa + ecdsa.derRepresentation
      } catch {
        throw CryptoFailure.refused("sign")
      }
    }
  }

  /// Drops the key from memory, so every later sign throws; the stored key stays. Idempotent.
  func release() {
    signers.withLock { $0 = nil }
  }

  static let idByteCount = 16

  private static func newId() throws -> String {
    try SecureRandom.bytes(length: Double(idByteCount)).map { String(format: "%02x", $0) }
      .joined()
  }

  /// Refuses an id that is not 32 lowercase hex digits, the only form `generate` makes.
  private static func checkId(_ id: String, _ operation: String) throws {
    let digits = Array(id.utf8)
    let isHex = digits.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    guard digits.count == 2 * idByteCount, isHex else {
      throw CryptoFailure.invalidArgument("\(operation): the id is not 32 lowercase hex digits")
    }
  }
}

// Keeps key material out of logs, string interpolation and dump().
extension SigningKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
  var description: String { "SigningKey(redacted)" }
  var debugDescription: String { description }
  var customMirror: Mirror { Mirror(self, children: [:]) }
}
