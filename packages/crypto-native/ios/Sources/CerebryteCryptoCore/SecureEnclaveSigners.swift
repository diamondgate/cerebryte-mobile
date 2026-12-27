import CryptoKit
import Foundation
import Security

/// Both halves of a signing key in this device's Secure Enclave, as the engine's
/// SecureEnclaveCompositeSigningKey holds them. The private halves never leave it: what the
/// process holds are blobs that only this Secure Enclave can use, and only for signing.
///
/// Compiled into every build, so the simulator build checks it, but only a device build signs with
/// it: a simulator has no Secure Enclave.
struct SecureEnclaveSigners: ComponentSigners {
  static let recordTag = Data("cerebryte-secure-enclave-signing-key-v1\n".utf8)
  static let protection = SigningKeyProtection(mldsa: .hardware, ecdsa: .hardware)

  private let mldsa: SecureEnclave.MLDSA65.PrivateKey
  private let ecdsa: SecureEnclave.P256.Signing.PrivateKey

  private init(
    mldsa: SecureEnclave.MLDSA65.PrivateKey, ecdsa: SecureEnclave.P256.Signing.PrivateKey
  ) {
    self.mldsa = mldsa
    self.ecdsa = ecdsa
  }

  /// Both halves fresh in the Secure Enclave. Usable once the device has been unlocked after it
  /// starts, with no further condition such as presence, and never on another device: CryptoKit's
  /// default access control, given here so the choice does not move with the SDK. Where the
  /// Secure Enclave cannot make either half, this throws, and no software key is made instead.
  static func generate() throws -> SecureEnclaveSigners {
    let unavailable = CryptoFailure.hardwareUnavailable(
      "generateSigningKey: the Secure Enclave could not make an ML-DSA-65 and a P-256 key on this "
        + "device, and no software key is made in their place")
    guard SecureEnclave.isAvailable,
      let access = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [], nil)
    else { throw unavailable }
    do {
      return SecureEnclaveSigners(
        mldsa: try SecureEnclave.MLDSA65.PrivateKey(accessControl: access),
        ecdsa: try SecureEnclave.P256.Signing.PrivateKey(accessControl: access))
    } catch {
      throw unavailable
    }
  }

  init(mldsaBlob: Data, ecdsaBlob: Data) throws {
    self.init(
      mldsa: try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: mldsaBlob),
      ecdsa: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: ecdsaBlob))
  }

  var mldsaBlob: Data { mldsa.dataRepresentation }
  var ecdsaBlob: Data { ecdsa.dataRepresentation }
  var mldsaPublicKey: MLDSA65.PublicKey { mldsa.publicKey }
  var ecdsaPublicKey: P256.Signing.PublicKey { ecdsa.publicKey }

  func mldsaSignature(for representative: Data, context: Data) throws -> Data {
    try mldsa.signature(for: representative, context: context)
  }

  func ecdsaSignature(for representative: Data) throws -> P256.Signing.ECDSASignature {
    try ecdsa.signature(for: representative)
  }
}

// Keeps the blobs out of logs, string interpolation and dump().
extension SecureEnclaveSigners: CustomStringConvertible, CustomDebugStringConvertible,
  CustomReflectable
{
  var description: String { "SecureEnclaveSigners(redacted)" }
  var debugDescription: String { description }
  var customMirror: Mirror { Mirror(self, children: [:]) }
}
