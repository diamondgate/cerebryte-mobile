import Foundation
import Security

/// Cryptographically secure random bytes from the system's generator.
enum SecureRandom {
  /// The most bytes one call returns. The JavaScript adapter asks for no more at a time.
  static let maxLength = 65_536

  enum Failure: LocalizedError {
    case invalidLength(Double)
    case generator(OSStatus)

    var errorDescription: String? {
      switch self {
      case .invalidLength(let length):
        "randomBytes: length \(length) is not a whole number from 0 to \(SecureRandom.maxLength)"
      case .generator(let status):
        "randomBytes: the system random generator failed with status \(status)"
      }
    }
  }

  /// Takes the length as JavaScript sends it, a Double, so NaN, infinities, fractions and huge
  /// values are refused here instead of trapping or truncating in a conversion to Int.
  static func bytes(length: Double) throws -> Data {
    guard length.isFinite, let count = Int(exactly: length), (0...maxLength).contains(count) else {
      throw Failure.invalidLength(length)
    }
    var data = Data(count: count)
    guard count > 0 else { return data }
    let status = data.withUnsafeMutableBytes { buffer in
      SecRandomCopyBytes(kSecRandomDefault, count, buffer.baseAddress!)
    }
    guard status == errSecSuccess else { throw Failure.generator(status) }
    return data
  }
}
