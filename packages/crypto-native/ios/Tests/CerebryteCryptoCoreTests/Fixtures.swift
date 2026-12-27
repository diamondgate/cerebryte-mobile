import Foundation
import XCTest

/// The repository's files, found from this source file's path. The iOS Simulator runs tests as a
/// process on the Mac, so the path is readable there as it is in a macOS test.
enum Fixtures {
  /// packages/crypto-native/ios/Tests/CerebryteCryptoCoreTests/Fixtures.swift, five levels down.
  static let repository = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

  /// The transcript `npm run vectors:native` writes. Not checked in: CI generates it.
  static let transcript = repository.appending(
    path: "packages/crypto-native/ios/Tests/provider-transcript.json")

  /// A JSON object from spec/engine, the engine's vectors pinned by spec/engine/PIN.json.
  static func engine(_ name: String) throws -> [String: Any] {
    try object(at: repository.appending(path: "spec/engine/\(name)"))
  }

  static func object(at url: URL) throws -> [String: Any] {
    let data = try Data(contentsOf: url)
    return try XCTUnwrap(
      try JSONSerialization.jsonObject(with: data) as? [String: Any], "\(url.path) is not an object"
    )
  }
}

extension Data {
  /// Strict standard base64, as the vectors and the transcript give bytes.
  init(base64 text: Any?) throws {
    let string = try XCTUnwrap(text as? String, "not a base64 string")
    self = try XCTUnwrap(Data(base64Encoded: string), "not base64")
  }

  /// Lowercase hex, as some vector fields give bytes.
  init(hex text: Any?) throws {
    let string = try XCTUnwrap(text as? String, "not a hex string")
    let digits = Array(string.utf8)
    guard digits.count % 2 == 0 else { throw HexError() }
    var bytes = Data(capacity: digits.count / 2)
    for index in stride(from: 0, to: digits.count, by: 2) {
      guard let high = Self.nibble(digits[index]), let low = Self.nibble(digits[index + 1]) else {
        throw HexError()
      }
      bytes.append(high << 4 | low)
    }
    self = bytes
  }

  private static func nibble(_ digit: UInt8) -> UInt8? {
    switch digit {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): digit - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): digit - UInt8(ascii: "a") + 10
    default: nil
    }
  }

  private struct HexError: Error {}
}
