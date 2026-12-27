import CryptoKit
import Foundation
import Security

/// A stored signing key, ported from the engine's Secure Enclave key file:
///
/// ```
/// tag || u32 length || ML-DSA-65 blob || u32 length || P-256 blob || composite public key (2017
///     bytes) || SHA-256 of everything before it
/// ```
///
/// The tag names the kind of key and the format's version, so a build reloads only the kind it
/// writes. CryptoKit stops the process, rather than throwing, on some blobs that are not its own of
/// that kind, so the tag, the lengths and the digest are all checked before any blob reaches it.
/// The digest catches damage, not a writer: only this app can write its Keychain items.
enum SigningKeyRecord {
  /// Each blob, at most: well above the few kilobytes the Secure Enclave writes.
  static let blobLimit = 16 << 10
  private static let digestCount = 32

  static func sizeLimit(tag: Data) -> Int {
    tag.count + 2 * (4 + blobLimit) + CompositeSignature.publicKeyCount + digestCount
  }

  /// The record, or nil for a blob that is empty or over the limit.
  static func encode(tag: Data, mldsaBlob: Data, ecdsaBlob: Data, publicKey: Data) -> Data? {
    var record = tag
    for blob in [mldsaBlob, ecdsaBlob] {
      guard (1...blobLimit).contains(blob.count) else { return nil }
      record.append(contentsOf: withUnsafeBytes(of: UInt32(blob.count).bigEndian, Array.init))
      record.append(blob)
    }
    record.append(publicKey)
    record.append(contentsOf: SHA256.hash(data: record))
    return record
  }

  /// The blobs and the recorded public key, when the tag, every length and the digest are right.
  static func parse(_ record: Data, tag: Data) -> (
    mldsaBlob: Data, ecdsaBlob: Data, publicKey: Data
  )? {
    let bytes = [UInt8](record)
    guard bytes.count > tag.count + digestCount, bytes.count <= sizeLimit(tag: tag),
      bytes.starts(with: tag)
    else { return nil }
    let body = bytes[..<(bytes.count - digestCount)]
    guard Data(SHA256.hash(data: body)) == Data(bytes[(bytes.count - digestCount)...]) else {
      return nil
    }
    var offset = tag.count
    var blobs: [Data] = []
    for _ in 0..<2 {
      guard body.count - offset >= 4 else { return nil }
      let count = bytes[offset..<(offset + 4)].reduce(0) { $0 << 8 | Int($1) }
      offset += 4
      guard (1...blobLimit).contains(count), body.count - offset >= count else { return nil }
      blobs.append(Data(bytes[offset..<(offset + count)]))
      offset += count
    }
    guard body.count - offset == CompositeSignature.publicKeyCount else { return nil }
    return (blobs[0], blobs[1], Data(bytes[offset..<body.count]))
  }
}

/// Signing key records as Keychain generic passwords, one per key under its id: readable once the
/// device has been unlocked after it starts, never synchronized, and never restored to another
/// device.
enum SigningKeyStore {
  static let service = "CerebryteCrypto.signingKey"

  private static func query(id: String) -> [CFString: Any] {
    [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: service,
      kSecAttrAccount: id,
      kSecAttrSynchronizable: kCFBooleanFalse as Any,
    ]
  }

  /// Stores `record` under `id`, never replacing an item already there.
  static func add(id: String, record: Data) throws {
    var attributes = query(id: id)
    attributes[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    attributes[kSecValueData] = record
    let status = SecItemAdd(attributes as CFDictionary, nil)
    guard status == errSecSuccess else {
      throw CryptoFailure.keychain("generateSigningKey", status)
    }
  }

  /// The record under `id`, or nil where there is none.
  static func read(id: String) throws -> Data? {
    var lookup = query(id: id)
    lookup[kSecReturnData] = true
    lookup[kSecMatchLimit] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(lookup as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess else { throw CryptoFailure.keychain("loadSigningKey", status) }
    guard let data = item as? Data else { throw CryptoFailure.unrecognized("loadSigningKey") }
    return data
  }

  /// Removes the item under `id`, if there is one.
  static func delete(id: String) throws {
    let status = SecItemDelete(query(id: id) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw CryptoFailure.keychain("deleteSigningKey", status)
    }
  }
}
