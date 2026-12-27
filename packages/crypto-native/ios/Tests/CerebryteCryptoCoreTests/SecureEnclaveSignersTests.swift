import CryptoKit
import Foundation
import XCTest

@testable import CerebryteCryptoCore

/// The Secure Enclave signer itself, wherever there is a Secure Enclave: on a device, and on a
/// simulator whose runtime emulates one. A simulator build never signs with it, as the emulation
/// is not secure hardware; these tests only check the code. They skip where there is none.
final class SecureEnclaveSignersTests: XCTestCase {
  override func setUpWithError() throws {
    try XCTSkipUnless(SecureEnclave.isAvailable, "no Secure Enclave here")
  }

  private func key() throws -> SigningKey {
    try SigningKey(id: "", signers: SecureEnclaveSigners.generate())
  }

  func testReportsBothHalvesAsHardware() throws {
    let key = try key()
    XCTAssertEqual(key.protection, SigningKeyProtection(mldsa: .hardware, ecdsa: .hardware))
    XCTAssertEqual(key.protection.dictionary, ["mldsa": "hardware", "ecdsa": "hardware"])
  }

  func testSignsWhatVerifyAccepts() throws {
    let key = try key()
    let message = SigningKeyChecks.message
    let context = SigningKeyChecks.context
    var signature = try key.sign(message: message, context: context)
    XCTAssertTrue(
      CompositeSignature.verify(
        publicKey: key.publicKey, signature: signature, message: message, context: context))
    signature[0] ^= 0x01
    XCTAssertFalse(
      CompositeSignature.verify(
        publicKey: key.publicKey, signature: signature, message: message, context: context))
  }

  /// Whether the Secure Enclave's ML-DSA signs hedged, as the software key does.
  func testSignsTheSameMessageDifferentlyEachTime() throws {
    try SigningKeyChecks.signsDifferentlyEachTime(try key())
  }

  func testReloadsFromItsRecord() throws {
    try SigningKeyChecks.reloadsFromItsRecord(SecureEnclaveSigners.self)
  }
}
