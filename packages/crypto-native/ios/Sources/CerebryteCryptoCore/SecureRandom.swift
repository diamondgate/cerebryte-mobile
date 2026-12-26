import Foundation
import Security

/// Cryptographically secure random bytes from the system's generator.
enum SecureRandom {
  /// The most bytes one call returns. The JavaScript adapter holds calls to the same limit.
  static let maxLength = 65_536

  enum Failure: LocalizedError {
    case lengthOutOfRange(Int)
    case generator(OSStatus)

    var errorDescription: String? {
      switch self {
      case .lengthOutOfRange(let length):
        "randomBytes: length \(length) is outside 0 to \(SecureRandom.maxLength)"
      case .generator(let status):
        "randomBytes: the system random generator failed with status \(status)"
      }
    }
  }

  static func bytes(count: Int) throws -> Data {
    guard (0...maxLength).contains(count) else { throw Failure.lengthOutOfRange(count) }
    var data = Data(count: count)
    guard count > 0 else { return data }
    let status = data.withUnsafeMutableBytes { buffer in
      SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
    }
    guard status == errSecSuccess else { throw Failure.generator(status) }
    return data
  }
}
