import Foundation
import XCTest

@testable import CerebryteCryptoCore

final class AesGcmTests: XCTestCase {
  private let key = Data((0..<32).map { UInt8($0) })
  private let nonce = Data((0..<12).map { UInt8(0xa0 + $0) })
  private let aad = Data("header".utf8)

  /// The test case of McGrew and Viega's GCM specification with a 256-bit key, an empty plaintext
  /// and no associated data (test case 13).
  func testGivesTheSpecificationsTagForAnEmptyPlaintext() throws {
    let sealed = try AesGcm.seal(
      key: Data(count: 32), nonce: Data(count: 12), plaintext: Data(), additionalData: Data())
    XCTAssertEqual(sealed, try Data(hex: "530f8afbc74536b9a963b4f1c4cb738b"))
  }

  func testOpensWhatItSeals() throws {
    let plaintext = Data("payload".utf8)
    let sealed = try AesGcm.seal(key: key, nonce: nonce, plaintext: plaintext, additionalData: aad)
    XCTAssertEqual(sealed.count, plaintext.count + AesGcm.tagCount)
    XCTAssertEqual(
      try AesGcm.open(key: key, nonce: nonce, ciphertext: sealed, additionalData: aad), plaintext)
  }

  func testRefusesAnythingThatDoesNotAuthenticate() throws {
    let sealed = try AesGcm.seal(
      key: key, nonce: nonce, plaintext: Data([1, 2]), additionalData: aad)
    var flipped = sealed
    flipped[flipped.count - 1] ^= 0x01
    var otherNonce = nonce
    otherNonce[0] ^= 0x01
    var otherKey = key
    otherKey[0] ^= 0x01
    let attempts: [(name: String, key: Data, nonce: Data, ciphertext: Data, aad: Data)] = [
      ("a flipped tag", key, nonce, flipped, aad),
      ("other data", key, nonce, sealed, Data()),
      ("another nonce", key, otherNonce, sealed, aad),
      ("another key", otherKey, nonce, sealed, aad),
    ]
    for attempt in attempts {
      XCTAssertThrowsError(
        try AesGcm.open(
          key: attempt.key, nonce: attempt.nonce, ciphertext: attempt.ciphertext,
          additionalData: attempt.aad), attempt.name
      ) { error in
        XCTAssertEqual(error as? CryptoFailure, .refused("aesGcmOpen"), attempt.name)
      }
    }
  }

  func testRefusesKeysNoncesAndCiphertextsOfTheWrongLength() {
    for count in [0, 16, 31, 33] {
      XCTAssertThrowsError(
        try AesGcm.seal(
          key: Data(count: count), nonce: nonce, plaintext: Data(), additionalData: Data()))
      XCTAssertThrowsError(
        try AesGcm.open(
          key: Data(count: count), nonce: nonce, ciphertext: Data(count: 16), additionalData: Data()
        ))
    }
    for count in [0, 11, 13, 16] {
      XCTAssertThrowsError(
        try AesGcm.seal(
          key: key, nonce: Data(count: count), plaintext: Data(), additionalData: Data()))
      XCTAssertThrowsError(
        try AesGcm.open(
          key: key, nonce: Data(count: count), ciphertext: Data(count: 16), additionalData: Data()))
    }
    XCTAssertThrowsError(
      try AesGcm.open(key: key, nonce: nonce, ciphertext: Data(count: 15), additionalData: Data())
    ) { error in
      XCTAssertEqual(
        error as? CryptoFailure,
        .invalidArgument("aesGcmOpen: the ciphertext is shorter than the tag"))
    }
  }
}
