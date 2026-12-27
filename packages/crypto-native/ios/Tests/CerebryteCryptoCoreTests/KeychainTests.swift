import CryptoKit
import Foundation
import Security
import XCTest

@testable import CerebryteCryptoCore

/// Storing signing keys in the Keychain: generate, reload, sign, delete. Only a test host with a
/// Keychain entitlement can reach the Keychain. The SwiftPM test host on a simulator has none, so
/// there these skip. They run in the KeychainHost app on a simulator, which CI runs, and on a
/// device, and in either a Keychain refused for want of an entitlement fails them.
/// Every key a test stores is deleted after it.
final class KeychainTests: XCTestCase {
  private let message = SigningKeyChecks.message
  private let context = SigningKeyChecks.context
  private var ids: [String] = []

  override func setUpWithError() throws {
    var item: CFTypeRef?
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword, kSecAttrService: SigningKeyStore.service,
      kSecAttrAccount: String(repeating: "f", count: 32), kSecReturnData: true,
    ]
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    #if targetEnvironment(simulator) && !KEYCHAIN_HOST
      try XCTSkipIf(
        status == errSecMissingEntitlement,
        "the SwiftPM test host has no Keychain entitlement: the KeychainHost app runs these")
    #endif
    guard status == errSecItemNotFound else {
      XCTFail("the Keychain answered status \(status)")
      throw CryptoFailure.keychain("setUp", status)
    }
  }

  override func tearDownWithError() throws {
    for id in ids { try SigningKeyStore.delete(id: id) }
  }

  private func generate() throws -> SigningKey {
    let key = try SigningKey.generate()
    ids.append(key.id)
    return key
  }

  /// A fresh id, whose item is deleted after the test.
  private func newId() throws -> String {
    let id = try SecureRandom.bytes(length: 16).map { String(format: "%02x", $0) }.joined()
    ids.append(id)
    return id
  }

  private func verify(_ signature: Data, _ key: SigningKey) -> Bool {
    CompositeSignature.verify(
      publicKey: key.publicKey, signature: signature, message: message, context: context)
  }

  func testStoresReloadsSignsAndDeletes() throws {
    let key = try generate()
    let loaded = try SigningKey.load(id: key.id)
    XCTAssertEqual(loaded.id, key.id)
    XCTAssertEqual(loaded.publicKey, key.publicKey)
    XCTAssertEqual(loaded.protection, PlatformSigners.protection)
    XCTAssertTrue(verify(try loaded.sign(message: message, context: context), key))

    try SigningKey.delete(id: key.id)
    XCTAssertThrowsError(try SigningKey.load(id: key.id)) { error in
      XCTAssertEqual(error as? CryptoFailure, .notFound("loadSigningKey"))
    }
    // Idempotent, and a key already loaded signs until it is released.
    try SigningKey.delete(id: key.id)
    XCTAssertTrue(verify(try loaded.sign(message: message, context: context), key))
  }

  func testKeepsTheStoredKeyOnceReleased() throws {
    let key = try generate()
    key.release()
    XCTAssertEqual(try SigningKey.load(id: key.id).publicKey, key.publicKey)
  }

  func testMakesAFreshKeyUnderAFreshIdEachTime() throws {
    let first = try generate()
    let second = try generate()
    XCTAssertNotEqual(first.id, second.id)
    XCTAssertNotEqual(first.publicKey, second.publicKey)
    for id in [first.id, second.id] {
      XCTAssertEqual(id.count, 32)
      XCTAssertTrue(id.allSatisfy { "0123456789abcdef".contains($0) }, id)
    }
  }

  func testStoresARecordOfThisBuildsKind() throws {
    let key = try generate()
    let stored = try XCTUnwrap(try SigningKeyStore.read(id: key.id))
    XCTAssertNotNil(SigningKeyRecord.parse(stored, tag: PlatformSigners.recordTag))
    XCTAssertEqual(key.protection, PlatformSigners.protection)
    #if !targetEnvironment(simulator)
      XCTAssertEqual(key.protection, SigningKeyProtection(mldsa: .hardware, ecdsa: .hardware))
    #endif
  }

  /// Readable after first unlock, only on this device, and never synchronized.
  func testStoresTheItemWithTheDecidedAttributes() throws {
    let key = try generate()
    var item: CFTypeRef?
    let query: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword, kSecAttrService: SigningKeyStore.service,
      kSecAttrAccount: key.id, kSecReturnAttributes: true,
      kSecAttrSynchronizable: kSecAttrSynchronizableAny,
    ]
    XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &item), errSecSuccess)
    let attributes = try XCTUnwrap(item as? [String: Any])
    XCTAssertEqual(
      attributes[kSecAttrAccessible as String] as? String,
      kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    XCTAssertEqual(attributes[kSecAttrSynchronizable as String] as? Bool, false)
    XCTAssertEqual(attributes[kSecAttrService as String] as? String, "CerebryteCrypto.signingKey")
  }

  func testRefusesStoredItemsItDidNotWrite() throws {
    let key = try generate()
    let stored = try XCTUnwrap(try SigningKeyStore.read(id: key.id))
    let otherKind = SigningKeyTests.otherTag + stored.dropFirst(PlatformSigners.recordTag.count)
    for (name, bytes) in [
      ("nothing", Data()), ("garbage", Data(repeating: 0x5a, count: 300)),
      ("the other kind's tag", otherKind),
    ] {
      let id = try newId()
      try SigningKeyStore.add(id: id, record: bytes)
      XCTAssertThrowsError(try SigningKey.load(id: id), name) { error in
        XCTAssertEqual(error as? CryptoFailure, .unrecognized("loadSigningKey"), name)
      }
    }
  }

  func testNeverReplacesAStoredItem() throws {
    let key = try generate()
    XCTAssertThrowsError(try SigningKeyStore.add(id: key.id, record: Data([1]))) { error in
      XCTAssertEqual(error as? CryptoFailure, .keychain("generateSigningKey", errSecDuplicateItem))
    }
    XCTAssertEqual(try SigningKey.load(id: key.id).publicKey, key.publicKey)
  }
}
