import CryptoKit
import Foundation
import XCTest

@testable import CerebryteCryptoCore

/// Signing keys as this build makes them, in memory: software on the simulator, the Secure
/// Enclave on a device. Each signature is checked with `CompositeSignature.verify`, which the
/// provider transcript holds to the core's verifier. KeychainTests covers storing them.
final class SigningKeyTests: XCTestCase {
  private let message = SigningKeyChecks.message
  private let context = SigningKeyChecks.context

  private func key() throws -> SigningKey {
    try SigningKey(id: "", signers: PlatformSigners.generate())
  }

  private func verify(
    _ signature: Data, _ key: SigningKey, message: Data? = nil, context: Data? = nil
  ) -> Bool {
    CompositeSignature.verify(
      publicKey: key.publicKey, signature: signature, message: message ?? self.message,
      context: context ?? self.context)
  }

  func testSignsWhatVerifyAccepts() throws {
    let key = try key()
    XCTAssertTrue(CompositeSignature.checkPublicKey(key.publicKey))
    for context in [Data(), Data([7]), Data(repeating: 0xc7, count: 255)] {
      let signature = try key.sign(message: message, context: context)
      XCTAssertTrue(verify(signature, key, context: context), "context of \(context.count)")
    }
    XCTAssertTrue(verify(try key.sign(message: Data(), context: context), key, message: Data()))
  }

  func testLaysOutTheMldsaHalfThenStrictDerEcdsa() throws {
    let key = try key()
    let signature = try key.sign(message: message, context: context)
    let der = signature.dropFirst(CompositeSignature.mldsaSignatureCount)
    XCTAssertTrue((8...72).contains(der.count))
    XCTAssertEqual(try P256.Signing.ECDSASignature(derRepresentation: der).derRepresentation, der)
    let mldsaKey = try MLDSA65.PublicKey(
      rawRepresentation: key.publicKey.prefix(CompositeSignature.mldsaPublicKeyCount))
    let representative = try XCTUnwrap(
      CompositeSignature.messageRepresentative(message: message, context: context))
    XCTAssertTrue(
      mldsaKey.isValidSignature(
        signature.prefix(CompositeSignature.mldsaSignatureCount), for: representative,
        context: CompositeSignature.label))
  }

  /// Hedged ML-DSA and randomized ECDSA: each half differs between two signatures of one message.
  func testSignsTheSameMessageDifferentlyEachTime() throws {
    try SigningKeyChecks.signsDifferentlyEachTime(try key())
  }

  func testSignatureFailsUnderAnotherContextMessageKeyOrBit() throws {
    let key = try key()
    let other = try self.key()
    let signature = try key.sign(message: message, context: context)
    XCTAssertFalse(verify(signature, key, context: Data()))
    XCTAssertFalse(verify(signature, key, context: context + Data([0])))
    XCTAssertFalse(verify(signature, key, message: message + Data([0])))
    XCTAssertFalse(verify(signature, other))
    for offset in [0, CompositeSignature.mldsaSignatureCount - 1, signature.count - 1] {
      var flipped = signature
      flipped[offset] ^= 0x01
      XCTAssertFalse(verify(flipped, key), "offset \(offset)")
    }
  }

  func testRefusesAContextOver255Bytes() throws {
    XCTAssertThrowsError(try key().sign(message: message, context: Data(count: 256))) { error in
      XCTAssertEqual(
        error as? CryptoFailure, .invalidArgument("sign: the context is over 255 bytes"))
    }
  }

  func testRefusesToSignOnceReleased() throws {
    let key = try key()
    key.release()
    key.release()
    XCTAssertThrowsError(try key.sign(message: message, context: context)) { error in
      XCTAssertEqual(error as? CryptoFailure, .released("The signing key"))
    }
  }

  func testReloadsFromItsRecord() throws {
    try SigningKeyChecks.reloadsFromItsRecord(PlatformSigners.self)
  }

  /// Records this build did not write are refused, and no blob reaches CryptoKit unless the
  /// record's framing is this build's own and its digest is right.
  func testRefusesRecordsItDidNotWrite() throws {
    let tag = PlatformSigners.recordTag
    let signers = try PlatformSigners.generate()
    let publicKey = try SigningKey(id: "", signers: signers).publicKey
    let otherPublicKey = try key().publicKey
    let other = try PlatformSigners.generate()
    let stored = try record(tag, signers.mldsaBlob, signers.ecdsaBlob, publicKey)
    XCTAssertNotNil(SigningKey.decode(id: "", record: stored, as: PlatformSigners.self))

    var damaged = stored
    damaged[damaged.count / 2] ^= 0x01
    let nextVersion = Data(tag.dropLast(2)) + Data("2\n".utf8)
    var cases: [(String, Data)] = [
      ("nothing", Data()),
      ("one byte", Data([0])),
      ("garbage", Data(repeating: 0x5a, count: 300)),
      ("a damaged byte", damaged),
      ("a dropped byte", stored.dropLast()),
      ("a byte more", stored + Data([0])),
      ("the tag alone", tag),
      (
        "the other kind's tag",
        try record(Self.otherTag, signers.mldsaBlob, signers.ecdsaBlob, publicKey)
      ),
      (
        "the next version's tag",
        try record(nextVersion, signers.mldsaBlob, signers.ecdsaBlob, publicKey)
      ),
      (
        "another key's public key",
        try record(tag, signers.mldsaBlob, signers.ecdsaBlob, otherPublicKey)
      ),
      ("halves of two keys", try record(tag, signers.mldsaBlob, other.ecdsaBlob, publicKey)),
      ("a body over the size limit", oversized(tag)),
    ]
    // Blobs this build's CryptoKit parses as its own kind. CryptoKit may stop the process on a
    // Secure Enclave blob that is not its own, so these run only for the software key.
    #if targetEnvironment(simulator)
      cases.append(("garbage blobs", try record(tag, Data(count: 64), Data(count: 32), publicKey)))
      cases.append(
        (
          "a short blob",
          try record(tag, signers.mldsaBlob.dropLast(), signers.ecdsaBlob, publicKey)
        ))
    #endif
    for (name, bytes) in cases {
      XCTAssertNil(SigningKey.decode(id: "", record: bytes, as: PlatformSigners.self), name)
    }
  }

  func testFramesTheRecordAsTheEngineFramesItsKeyFile() throws {
    let tag = Data("tag\n".utf8)
    let publicKey = Data(repeating: 3, count: CompositeSignature.publicKeyCount)
    let record = try XCTUnwrap(
      SigningKeyRecord.encode(
        tag: tag, mldsaBlob: Data([1]), ecdsaBlob: Data([2, 2]), publicKey: publicKey))
    let body = tag + Data([0, 0, 0, 1, 1, 0, 0, 0, 2, 2, 2]) + publicKey
    XCTAssertEqual(record, body + Data(SHA256.hash(data: body)))
    let parts = try XCTUnwrap(SigningKeyRecord.parse(record, tag: tag))
    XCTAssertEqual(
      [parts.mldsaBlob, parts.ecdsaBlob, parts.publicKey], [Data([1]), Data([2, 2]), publicKey])
    for mldsa in [Data(), Data(count: SigningKeyRecord.blobLimit + 1)] {
      XCTAssertNil(
        SigningKeyRecord.encode(
          tag: tag, mldsaBlob: mldsa, ecdsaBlob: Data([2]), publicKey: publicKey))
    }
  }

  func testRefusesAnIdThatIsNot32LowercaseHexDigits() throws {
    let id = String(repeating: "0a", count: 16)
    for bad in ["", id.uppercased(), String(id.dropLast()), id + "0", "../" + id.dropFirst(3)] {
      XCTAssertThrowsError(try SigningKey.load(id: bad), bad) { error in
        XCTAssertEqual(
          error as? CryptoFailure,
          .invalidArgument("loadSigningKey: the id is not 32 lowercase hex digits"))
      }
      XCTAssertThrowsError(try SigningKey.delete(id: bad), bad) { error in
        XCTAssertEqual(
          error as? CryptoFailure,
          .invalidArgument("deleteSigningKey: the id is not 32 lowercase hex digits"))
      }
    }
  }

  /// What is already stored must stay readable: changing any of these orphans every stored key.
  func testKeepsTheStoredFormatsNames() {
    XCTAssertEqual(SigningKeyStore.service, "CerebryteCrypto.signingKey")
    XCTAssertEqual(
      SecureEnclaveSigners.recordTag, Data("cerebryte-secure-enclave-signing-key-v1\n".utf8))
    #if targetEnvironment(simulator)
      XCTAssertEqual(
        SimulatorSigners.recordTag, Data("cerebryte-simulator-signing-key-v1\n".utf8))
    #endif
  }

  func testNeverWritesKeyMaterialIntoItsDescription() throws {
    let key = try key()
    XCTAssertEqual("\(key)", "SigningKey(redacted)")
    XCTAssertEqual(String(reflecting: key), "SigningKey(redacted)")
    XCTAssertTrue(Mirror(reflecting: key).children.isEmpty)
    let signers = try PlatformSigners.generate()
    XCTAssertTrue("\(signers)".hasSuffix("Signers(redacted)"))
    XCTAssertTrue(Mirror(reflecting: signers).children.isEmpty)
  }

  #if targetEnvironment(simulator)
    func testReportsSoftwareKeysOnTheSimulator() throws {
      let key = try key()
      XCTAssertEqual(key.protection, SigningKeyProtection(mldsa: .software, ecdsa: .software))
      XCTAssertEqual(key.protection.dictionary, ["mldsa": "software", "ecdsa": "software"])
    }
  #else
    func testReportsSecureEnclaveKeysOnADevice() throws {
      let key = try key()
      XCTAssertEqual(key.protection, SigningKeyProtection(mldsa: .hardware, ecdsa: .hardware))
      XCTAssertEqual(key.protection.dictionary, ["mldsa": "hardware", "ecdsa": "hardware"])
    }
  #endif

  /// The tag of the kind of key this build does not make.
  static let otherTag =
    PlatformSigners.recordTag == SecureEnclaveSigners.recordTag
    ? Data("cerebryte-simulator-signing-key-v1\n".utf8) : SecureEnclaveSigners.recordTag

  private func record(_ tag: Data, _ mldsa: Data, _ ecdsa: Data, _ publicKey: Data) throws -> Data {
    try XCTUnwrap(
      SigningKeyRecord.encode(
        tag: tag, mldsaBlob: Data(mldsa), ecdsaBlob: Data(ecdsa), publicKey: publicKey))
  }

  /// A well-framed record one byte over the size limit, its digest right.
  private func oversized(_ tag: Data) -> Data {
    var body = tag
    for count in [SigningKeyRecord.blobLimit, SigningKeyRecord.blobLimit + 1] {
      body.append(contentsOf: withUnsafeBytes(of: UInt32(count).bigEndian, Array.init))
      body.append(Data(count: count))
    }
    body.append(Data(count: CompositeSignature.publicKeyCount))
    return body + Data(SHA256.hash(data: body))
  }
}

/// Checks every kind of signer must pass.
enum SigningKeyChecks {
  static let message = Data("a signed object".utf8)
  static let context = Data("cerebryte test context".utf8)

  static func signsDifferentlyEachTime(
    _ key: SigningKey, file: StaticString = #filePath, line: UInt = #line
  ) throws {
    let first = try key.sign(message: message, context: context)
    let second = try key.sign(message: message, context: context)
    let count = CompositeSignature.mldsaSignatureCount
    XCTAssertNotEqual(
      first.prefix(count), second.prefix(count), "ML-DSA-65 half", file: file, line: line)
    XCTAssertNotEqual(
      first.dropFirst(count), second.dropFirst(count), "ECDSA half", file: file, line: line)
    for signature in [first, second] {
      XCTAssertTrue(
        CompositeSignature.verify(
          publicKey: key.publicKey, signature: signature, message: message, context: context),
        file: file, line: line)
    }
  }

  /// Writes the record `generate` stores, takes the key back from it, and signs with that.
  static func reloadsFromItsRecord<Signers: ComponentSigners>(
    _: Signers.Type, file: StaticString = #filePath, line: UInt = #line
  ) throws {
    let signers = try Signers.generate()
    let key = try SigningKey(id: "", signers: signers)
    let record = try XCTUnwrap(
      SigningKeyRecord.encode(
        tag: Signers.recordTag, mldsaBlob: signers.mldsaBlob, ecdsaBlob: signers.ecdsaBlob,
        publicKey: key.publicKey), file: file, line: line)
    let reloaded = try XCTUnwrap(
      SigningKey.decode(id: "", record: record, as: Signers.self), file: file, line: line)
    XCTAssertEqual(reloaded.publicKey, key.publicKey, file: file, line: line)
    XCTAssertEqual(reloaded.protection, Signers.protection, file: file, line: line)
    let signature = try reloaded.sign(message: message, context: context)
    XCTAssertTrue(
      CompositeSignature.verify(
        publicKey: key.publicKey, signature: signature, message: message, context: context),
      file: file, line: line)
  }
}
