// Only a simulator build has a software signer. A device build signs in the Secure Enclave or not
// at all, so this file compiles to nothing there.
#if targetEnvironment(simulator)
  import CryptoKit
  import Foundation

  /// Both halves of a signing key as software CryptoKit keys in memory, for the simulator, which
  /// has no Secure Enclave, so the provider can be tested there end to end. They are stored in the
  /// Keychain like the Secure Enclave's blobs, and the provider reports them as software.
  struct SimulatorSigners: ComponentSigners {
    static let recordTag = Data("cerebryte-simulator-signing-key-v1\n".utf8)
    static let protection = SigningKeyProtection(mldsa: .software, ecdsa: .software)

    private let mldsa: MLDSA65.PrivateKey
    private let ecdsa: P256.Signing.PrivateKey

    static func generate() throws -> SimulatorSigners {
      do {
        return SimulatorSigners(mldsa: try MLDSA65.PrivateKey(), ecdsa: P256.Signing.PrivateKey())
      } catch {
        throw CryptoFailure.refused("generateSigningKey")
      }
    }

    private init(mldsa: MLDSA65.PrivateKey, ecdsa: P256.Signing.PrivateKey) {
      self.mldsa = mldsa
      self.ecdsa = ecdsa
    }

    /// The ML-DSA-65 seed with SHA3-256 of its public key, which CryptoKit checks, and the P-256
    /// scalar, as the engine's software key file holds them.
    init(mldsaBlob: Data, ecdsaBlob: Data) throws {
      self.init(
        mldsa: try MLDSA65.PrivateKey(integrityCheckedRepresentation: mldsaBlob),
        ecdsa: try P256.Signing.PrivateKey(rawRepresentation: ecdsaBlob))
    }

    var mldsaBlob: Data { mldsa.integrityCheckedRepresentation }
    var ecdsaBlob: Data { ecdsa.rawRepresentation }
    var mldsaPublicKey: MLDSA65.PublicKey { mldsa.publicKey }
    var ecdsaPublicKey: P256.Signing.PublicKey { ecdsa.publicKey }

    func mldsaSignature(for representative: Data, context: Data) throws -> Data {
      try mldsa.signature(for: representative, context: context)
    }

    func ecdsaSignature(for representative: Data) throws -> P256.Signing.ECDSASignature {
      try ecdsa.signature(for: representative)
    }
  }

  // Keeps key material out of logs, string interpolation and dump().
  extension SimulatorSigners: CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
  {
    var description: String { "SimulatorSigners(redacted)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [:]) }
  }
#endif
