import Foundation
import XCTest

@testable import CerebryteCryptoCore

/// RFC 10073's own vector (Appendix E, id-MLDSA65-ECDSA-P256-SHA512), and the encodings `verify`
/// and `checkPublicKey` must refuse.
final class CompositeSignatureTests: XCTestCase {
  private var publicKey = Data()
  private var message = Data()
  private var context = Data()
  /// Over an empty context.
  private var signature = Data()
  /// Over `context`. Its ECDSA half is high-S.
  private var signatureWithContext = Data()

  override func setUpWithError() throws {
    let vector = try Fixtures.engine("rfc10073-mldsa65-ecdsa-p256-sha512.json")
    publicKey = try Data(base64: vector["pk"])
    message = try Data(base64: vector["m"])
    context = try Data(base64: vector["ctx"])
    signature = try Data(base64: vector["s"])
    signatureWithContext = try Data(base64: vector["sWithContext"])
  }

  private func verify(
    _ signature: Data, context: Data? = nil, publicKey: Data? = nil, message: Data? = nil
  ) -> Bool {
    CompositeSignature.verify(
      publicKey: publicKey ?? self.publicKey, signature: signature,
      message: message ?? self.message, context: context ?? Data())
  }

  /// The DER ECDSA half of `signature`.
  private func ecdsaHalf(_ signature: Data) -> Data {
    signature.dropFirst(CompositeSignature.mldsaSignatureCount)
  }

  private func withEcdsa(_ signature: Data, _ der: Data) -> Data {
    signature.prefix(CompositeSignature.mldsaSignatureCount) + der
  }

  func testVerifiesTheVectorOverAnEmptyContext() {
    XCTAssertTrue(CompositeSignature.checkPublicKey(publicKey))
    XCTAssertTrue(verify(signature))
  }

  func testVerifiesTheVectorWithContextAlthoughItsEcdsaHalfIsHighS() throws {
    let der = ecdsaHalf(signatureWithContext)
    // SEQUENCE { INTEGER r, INTEGER s }, and s is high when it is above (n - 1) / 2.
    let rCount = Int(der[der.startIndex + 3])
    let s = Data(der[(der.startIndex + 6 + rCount)...].drop(while: { $0 == 0 }))
    let halfOrder = try Data(
      hex: "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8")
    XCTAssertEqual(s.count, 32)
    XCTAssertTrue(halfOrder.lexicographicallyPrecedes(s))
    XCTAssertTrue(verify(signatureWithContext, context: context))
  }

  func testRefusesEachSignatureUnderTheOtherContext() {
    XCTAssertFalse(verify(signature, context: context))
    XCTAssertFalse(verify(signatureWithContext))
  }

  func testRefusesAnotherMessage() {
    XCTAssertFalse(verify(signature, message: message + Data([0])))
  }

  func testRefusesHalvesRecombinedAcrossContexts() {
    let recombined = withEcdsa(signature, ecdsaHalf(signatureWithContext))
    XCTAssertFalse(verify(recombined))
    XCTAssertFalse(verify(recombined, context: context))
  }

  func testRefusesAFlippedByteInEitherHalf() {
    for offset in [0, CompositeSignature.mldsaSignatureCount - 1, signature.count - 1] {
      var flipped = signature
      flipped[offset] ^= 0x01
      XCTAssertFalse(verify(flipped), "offset \(offset)")
    }
  }

  func testRefusesEcdsaHalvesThatAreNotStrictDer() {
    let der = ecdsaHalf(signature)
    let content = der.dropFirst(2)
    let rCount = Int(content[content.startIndex + 1])
    let r = content.dropFirst(2).prefix(rCount)
    let rest = content.dropFirst(2 + rCount)
    // r with one more leading zero than minimal, the lengths fixed up.
    let paddedR = Data([0x02, UInt8(rCount + 1), 0x00]) + r
    let nonMinimal = Data([0x30, UInt8(content.count + 1)]) + paddedR + rest
    let cases: [(String, Data)] = [
      ("a byte after the sequence", der + Data([0x00])),
      ("a long-form sequence length", Data([0x30, 0x81, UInt8(content.count)]) + content),
      ("a non-minimal integer", nonMinimal),
      ("a sequence length one too long", Data([0x30, UInt8(content.count + 1)]) + content),
      ("a truncated sequence", der.dropLast()),
      ("no ECDSA half", Data()),
      ("a set instead of a sequence", Data([0x31]) + der.dropFirst()),
    ]
    for (name, bad) in cases {
      XCTAssertFalse(verify(withEcdsa(signature, bad)), name)
    }
  }

  func testRefusesANegativeIntegerThatReadsAsTheSameScalar() throws {
    // The high-S half's s has its top bit set, so DER gives it a 0x00 sign byte. Without that
    // byte the INTEGER is negative, though its magnitude is the same s.
    let der = ecdsaHalf(signatureWithContext)
    let rCount = Int(der[der.startIndex + 3])
    let sLength = der.startIndex + 5 + rCount
    XCTAssertEqual(der[sLength], 33)
    XCTAssertEqual(der[sLength + 1], 0x00)
    var negative = Data([0x30, UInt8(der.count - 3)]) + der[(der.startIndex + 2)..<sLength]
    negative += Data([32]) + der[(sLength + 2)...]
    XCTAssertFalse(verify(withEcdsa(signatureWithContext, negative), context: context))
  }

  func testRefusesASignatureShorterThanTheMldsaHalf() {
    XCTAssertFalse(verify(signature.prefix(CompositeSignature.mldsaSignatureCount - 1)))
    XCTAssertFalse(verify(Data()))
  }

  func testTakesAContextOfAtMost255Bytes() {
    XCTAssertNotNil(
      CompositeSignature.messageRepresentative(message: message, context: Data(count: 255)))
    XCTAssertNil(
      CompositeSignature.messageRepresentative(message: message, context: Data(count: 256)))
    XCTAssertFalse(verify(signature, context: Data(count: 256)))
  }

  func testFramesTheMessageRepresentativeAsRfc10073Does() throws {
    let representative = try XCTUnwrap(
      CompositeSignature.messageRepresentative(message: Data("M".utf8), context: Data([1, 2])))
    let expected =
      Data("CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-ECDSA-P256-SHA512".utf8)
      + Data([2, 1, 2]) + Hashes.sha512(Data("M".utf8))
    XCTAssertEqual(representative, expected)
  }

  func testRefusesPublicKeysThatAreNotCanonical() {
    let point = CompositeSignature.mldsaPublicKeyCount
    var offCurve = publicKey
    offCurve[offCurve.count - 1] ^= 0x01
    var cases: [(String, Data)] = [
      ("one byte short", publicKey.dropLast()),
      ("one byte long", publicKey + Data([0])),
      ("empty", Data()),
      ("a point off the curve", offCurve),
      ("all zero", Data(count: CompositeSignature.publicKeyCount)),
    ]
    for prefix: UInt8 in [0x00, 0x02, 0x03, 0x05, 0x06, 0x07] {
      var other = publicKey
      other[point] = prefix
      cases.append(("point form \(prefix)", other))
    }
    for (name, key) in cases {
      XCTAssertFalse(CompositeSignature.checkPublicKey(key), name)
      XCTAssertFalse(verify(signature, publicKey: key), name)
    }
  }

  func testVerifiesWithAnotherKeyAsFalse() {
    var otherMldsa = publicKey
    otherMldsa[0] ^= 0x01
    XCTAssertTrue(CompositeSignature.checkPublicKey(otherMldsa))
    XCTAssertFalse(verify(signature, publicKey: otherMldsa))
  }
}
