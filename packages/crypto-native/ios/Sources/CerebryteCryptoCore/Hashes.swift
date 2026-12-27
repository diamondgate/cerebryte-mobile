import CryptoKit
import Foundation

/// SHA-256 and SHA-512, from CryptoKit.
enum Hashes {
  static func sha256(_ data: Data) -> Data {
    Data(SHA256.hash(data: data))
  }

  static func sha512(_ data: Data) -> Data {
    Data(SHA512.hash(data: data))
  }
}
