import Foundation
import XCTest

@testable import CerebryteCryptoCore

/// The engine's xwing.json (draft-connolly-cfrg-xwing-kem-06), and the encapsulation key check.
/// CryptoKit takes no encapsulation randomness, so the vectors check the public key from the seed
/// and decapsulation; the HPKE tests check encapsulation by opening what it sealed.
final class XWingTests: XCTestCase {
  private func cases() throws -> [[String: Any]] {
    try XCTUnwrap(try Fixtures.engine("xwing.json")["cases"] as? [[String: Any]])
  }

  private func vectorPublicKey() throws -> Data {
    try Data(base64: try XCTUnwrap(try cases().first)["public_key"])
  }

  func testDerivesThePublicKeyAndDecapsulatesAsEveryVectorDoes() throws {
    let cases = try cases()
    XCTAssertEqual(cases.count, 7)
    for vector in cases {
      let name = vector["name"] as? String ?? "?"
      let key = try XWingKey.fromSeed(try Data(base64: vector["seed"]))
      XCTAssertEqual(key.publicKey, try Data(base64: vector["public_key"]), name)
      XCTAssertEqual(
        try key.decapsulate(try Data(base64: vector["ciphertext"])), try Data(base64: vector["ss"]),
        name)
      XCTAssertTrue(XWingKey.checkEncapsulationKey(key.publicKey), name)
    }
  }

  func testRefusesASeedThatIsNot32Bytes() {
    for count in [0, 31, 33, 64] {
      XCTAssertThrowsError(try XWingKey.fromSeed(Data(count: count))) { error in
        XCTAssertEqual(
          error as? CryptoFailure,
          .invalidArgument("decapsulationKeyFromSeed: the seed is not 32 bytes"))
      }
    }
  }

  func testRefusesAnEncapsulationThatIsNot1120Bytes() throws {
    let key = try XWingKey.generate()
    for count in [0, 1119, 1121] {
      XCTAssertThrowsError(try key.decapsulate(Data(count: count)))
    }
  }

  func testGeneratesFreshKeysThatPassTheCheck() throws {
    let first = try XWingKey.generate()
    let second = try XWingKey.generate()
    XCTAssertEqual(first.publicKey.count, XWingKey.publicKeyCount)
    XCTAssertNotEqual(first.publicKey, second.publicKey)
    XCTAssertTrue(XWingKey.checkEncapsulationKey(first.publicKey))
  }

  func testRefusesAKeyOfTheWrongLength() throws {
    let publicKey = try vectorPublicKey()
    for key in [publicKey.dropLast(), publicKey + Data([0]), Data()] {
      XCTAssertFalse(XWingKey.checkEncapsulationKey(Data(key)))
    }
    XCTAssertFalse(XWingKey.checkEncapsulationKey(Data(count: XWingKey.publicKeyCount)))
  }

  /// `publicKey` with ML-KEM coefficient `index` (0 to 767) set to `value`, 12 bits each.
  private func withCoefficient(_ publicKey: Data, _ index: Int, _ value: Int) -> Data {
    var key = publicKey
    let offset = 3 * (index >> 1)
    if index % 2 == 0 {
      key[offset] = UInt8(value & 0xff)
      key[offset + 1] = key[offset + 1] & 0xf0 | UInt8(value >> 8)
    } else {
      key[offset + 1] = key[offset + 1] & 0x0f | UInt8((value & 0x0f) << 4)
      key[offset + 2] = UInt8(value >> 4)
    }
    return key
  }

  func testRefusesAnMlkemCoefficientOfQOrMoreAndTakesQMinusOne() throws {
    let publicKey = try vectorPublicKey()
    for index in [0, 1, 766, 767] {
      XCTAssertFalse(XWingKey.checkEncapsulationKey(withCoefficient(publicKey, index, 3329)))
      XCTAssertFalse(XWingKey.checkEncapsulationKey(withCoefficient(publicKey, index, 4095)))
      XCTAssertTrue(XWingKey.checkEncapsulationKey(withCoefficient(publicKey, index, 3328)))
    }
  }

  func testRefusesAnX25519KeyOfSmallOrder() throws {
    let publicKey = try vectorPublicKey()
    /// A small u as 32 little-endian bytes.
    func littleEndian(_ low: [UInt8]) -> Data { Data(low) + Data(count: 32 - low.count) }
    let p: [UInt8] = [0xed] + Array(repeating: 0xff, count: 30) + [0x7f]
    let points: [(String, Data)] = [
      ("u = 0", littleEndian([0])),
      ("u = 1", littleEndian([1])),
      ("u = p - 1", Data([0xec] + p.dropFirst())),
      ("u = p", Data(p)),
      ("u = p + 1", Data([0xee] + p.dropFirst())),
      (
        "order 8, first",
        try Data(hex: "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
      ),
      (
        "order 8, second",
        try Data(hex: "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")
      ),
    ]
    for (name, u) in points {
      XCTAssertFalse(XWingKey.checkEncapsulationKey(publicKey.prefix(1184) + u), name)
    }
  }

  func testReleaseDropsTheKeySoEveryLaterUseThrows() throws {
    let key = try XWingKey.fromSeed(try Data(base64: try XCTUnwrap(try cases().first)["seed"]))
    let encapsulation = Data(count: XWingKey.encapsulationCount)
    key.release()
    key.release()
    XCTAssertThrowsError(try key.decapsulate(encapsulation)) { error in
      XCTAssertEqual(error as? CryptoFailure, .released("The X-Wing key"))
    }
    XCTAssertThrowsError(
      try Hpke.setupRecipient(key: key, encapsulation: encapsulation, info: Data())
    ) { error in
      XCTAssertEqual(error as? CryptoFailure, .released("The X-Wing key"))
    }
    XCTAssertEqual(key.publicKey.count, XWingKey.publicKeyCount)
  }
}
