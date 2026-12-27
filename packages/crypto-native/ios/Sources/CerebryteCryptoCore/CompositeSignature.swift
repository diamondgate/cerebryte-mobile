import CryptoKit
import Foundation

/// RFC 10073 MLDSA65-ECDSA-P256-SHA512 verification on CryptoKit, ported from the engine's
/// CompositePublicKey: ML-DSA-65 and ecdsa-with-SHA256 on P-256, with SHA-512 as the pre-hash.
///
/// Both halves must verify. A high-S ECDSA half is accepted, as the RFC accepts it, so signatures
/// are malleable and their bytes must never serve as an identifier.
enum CompositeSignature {
  /// ASCII "CompositeAlgorithmSignatures2025" (RFC 10073 §2.2).
  static let prefix = Data("CompositeAlgorithmSignatures2025".utf8)
  /// Bound into M' and also passed to ML-DSA as its own context (§3.2, steps 2 and 4).
  static let label = Data("COMPSIG-MLDSA65-ECDSA-P256-SHA512".utf8)
  /// len(ctx) is a single byte (§2.2).
  static let maximumContextCount = 255
  static let mldsaPublicKeyCount = 1952
  static let mldsaSignatureCount = 3309
  /// The uncompressed X9.62 point, 0x04 || x || y (§4).
  static let ecdsaPublicKeyCount = 65
  static let publicKeyCount = mldsaPublicKeyCount + ecdsaPublicKeyCount

  /// The two halves of a composite public key.
  struct PublicKey {
    let mldsa: MLDSA65.PublicKey
    let ecdsa: P256.Signing.PublicKey

    /// Parses mldsaPK || tradPK (§4.1), or nil unless the bytes are the canonical 2017-byte
    /// encoding: each half parses and the pair re-encodes to exactly the bytes given. CryptoKit
    /// may tolerate other point forms; only bytes that re-encode identically are canonical.
    init?(rawRepresentation bytes: Data) {
      guard bytes.count == CompositeSignature.publicKeyCount,
        let mldsa = try? MLDSA65.PublicKey(
          rawRepresentation: bytes.prefix(CompositeSignature.mldsaPublicKeyCount)),
        let ecdsa = try? P256.Signing.PublicKey(
          x963Representation: bytes.dropFirst(CompositeSignature.mldsaPublicKeyCount))
      else { return nil }
      guard mldsa.rawRepresentation + ecdsa.x963Representation == bytes else { return nil }
      self.mldsa = mldsa
      self.ecdsa = ecdsa
    }
  }

  /// M' := Prefix || Label || len(ctx) || ctx || SHA-512(M) (§2.2), or nil for a context longer
  /// than 255 bytes.
  static func messageRepresentative(message: Data, context: Data) -> Data? {
    guard context.count <= maximumContextCount else { return nil }
    var representative = prefix + label
    representative.append(UInt8(context.count))
    representative.append(context)
    representative.append(contentsOf: SHA512.hash(data: message))
    return representative
  }

  /// Whether `publicKey` is a composite public key that `verify` accepts.
  static func checkPublicKey(_ publicKey: Data) -> Bool {
    PublicKey(rawRepresentation: Data(publicKey)) != nil
  }

  /// RFC 10073 §3.3: true only if both halves verify. False for a failed check and for any
  /// malformed input; it never throws.
  static func verify(publicKey: Data, signature: Data, message: Data, context: Data) -> Bool {
    // Copies, so the bytes checked are the bytes verified.
    let bytes = Data(signature)
    guard let key = PublicKey(rawRepresentation: Data(publicKey)),
      let representative = messageRepresentative(message: Data(message), context: Data(context))
    else { return false }
    let mldsaSignature = bytes.prefix(mldsaSignatureCount)
    let ecdsaDER = bytes.dropFirst(mldsaSignatureCount)
    // §4 requires DER; a parser that tolerates BER or padding would otherwise admit extra
    // encodings, so the half must re-encode to exactly the bytes received.
    guard mldsaSignature.count == mldsaSignatureCount,
      let ecdsaSignature = try? P256.Signing.ECDSASignature(derRepresentation: ecdsaDER),
      ecdsaSignature.derRepresentation == ecdsaDER
    else { return false }
    // isValidSignature(_:for:) on P-256 hashes with SHA-256, as ecdsa-with-SHA256 requires (§6).
    return key.mldsa.isValidSignature(mldsaSignature, for: representative, context: label)
      && key.ecdsa.isValidSignature(ecdsaSignature, for: representative)
  }
}
