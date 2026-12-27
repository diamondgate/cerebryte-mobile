import Foundation
import XCTest

@testable import CerebryteCryptoCore

/// Replays provider-transcript.json: every call the core's tests made on the test providers with
/// fixed inputs, which CryptoKit must answer as they did. `npm run vectors:native` writes it; a
/// missing transcript fails rather than skips, so CI cannot pass without replaying it.
final class TranscriptTests: XCTestCase {
  /// The methods the transcript must hold at least one entry of.
  private static let methods: Set<String> = [
    "verify", "checkPublicKey", "checkEncapsulationKey", "sha256", "sha512", "aesGcmOpen",
    "decapsulationKeyFromSeed", "decapsulate", "setupRecipient",
  ]

  func testCryptoKitAnswersEveryCallAsTheTestProvidersDid() throws {
    let path = Fixtures.transcript.path
    guard FileManager.default.fileExists(atPath: path) else {
      return XCTFail("\(path) is missing: run npm run vectors:native from the repository root")
    }
    let entries = try XCTUnwrap(
      try Fixtures.object(at: Fixtures.transcript)["entries"] as? [[String: Any]])
    var counts: [String: Int] = [:]
    for (index, entry) in entries.enumerated() {
      let method = try XCTUnwrap(entry["method"] as? String, "entry \(index)")
      try replay(method, entry, "entry \(index), \(method)")
      counts[method, default: 0] += 1
    }
    XCTAssertEqual(Set(counts.keys), Self.methods)
    let summary = counts.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }
    print("Replayed \(entries.count) transcript entries: \(summary.joined(separator: ", "))")
  }

  private func replay(_ method: String, _ entry: [String: Any], _ name: String) throws {
    func bytes(_ field: String) throws -> Data { try Data(base64: entry[field]) }
    switch method {
    case "verify":
      XCTAssertEqual(
        CompositeSignature.verify(
          publicKey: try bytes("publicKey"), signature: try bytes("signature"),
          message: try bytes("message"), context: try bytes("context")),
        try XCTUnwrap(entry["result"] as? Bool), name)
    case "checkPublicKey":
      XCTAssertEqual(
        CompositeSignature.checkPublicKey(try bytes("publicKey")),
        try XCTUnwrap(entry["result"] as? Bool), name)
    case "checkEncapsulationKey":
      XCTAssertEqual(
        XWingKey.checkEncapsulationKey(try bytes("publicKey")),
        try XCTUnwrap(entry["result"] as? Bool), name)
    case "sha256":
      XCTAssertEqual(Hashes.sha256(try bytes("data")), try bytes("result"), name)
    case "sha512":
      XCTAssertEqual(Hashes.sha512(try bytes("data")), try bytes("result"), name)
    case "aesGcmOpen":
      try expect(entry, name) {
        try AesGcm.open(
          key: try bytes("key"), nonce: try bytes("nonce"), ciphertext: try bytes("ciphertext"),
          additionalData: try bytes("additionalData"))
      }
    case "decapsulationKeyFromSeed":
      try expect(entry, name) { try XWingKey.fromSeed(try bytes("seed")).publicKey }
    case "decapsulate":
      try expect(entry, name) {
        try XWingKey.fromSeed(try bytes("seed")).decapsulate(try bytes("encapsulation"))
      }
    case "setupRecipient":
      try replayRecipient(entry, name)
    default:
      XCTFail("\(name): no replay for this method")
    }
  }

  /// Sets up the recipient, then runs its opens and releases in order, each answering as recorded.
  private func replayRecipient(_ entry: [String: Any], _ name: String) throws {
    let key = try XWingKey.fromSeed(try Data(base64: entry["seed"]))
    let setUp = {
      try Hpke.setupRecipient(
        key: key, encapsulation: try Data(base64: entry["encapsulation"]),
        info: try Data(base64: entry["info"]))
    }
    guard entry["rejects"] as? Bool != true else {
      return XCTAssertThrowsError(try setUp(), name)
    }
    let context = try setUp()
    let steps = try XCTUnwrap(entry["steps"] as? [[String: Any]], name)
    for (index, step) in steps.enumerated() {
      let stepName = "\(name), step \(index)"
      if step["release"] as? Bool == true {
        context.release()
        continue
      }
      let open = try XCTUnwrap(step["open"] as? [String: Any], stepName)
      let opening = {
        try context.open(
          try Data(base64: open["ciphertext"]),
          authenticating: try Data(base64: open["additionalData"]))
      }
      if step["rejects"] as? Bool == true {
        XCTAssertThrowsError(try opening(), stepName)
      } else if step["result"] is NSNull {
        XCTAssertNil(try opening(), stepName)
      } else {
        XCTAssertEqual(try opening(), try Data(base64: step["result"]), stepName)
      }
    }
  }

  /// Checks `call` gives the entry's bytes, or throws if the entry rejects.
  private func expect(_ entry: [String: Any], _ name: String, _ call: () throws -> Data) throws {
    if entry["rejects"] as? Bool == true {
      XCTAssertThrowsError(try call(), name)
    } else {
      XCTAssertEqual(try call(), try Data(base64: entry["result"]), name)
    }
  }
}
