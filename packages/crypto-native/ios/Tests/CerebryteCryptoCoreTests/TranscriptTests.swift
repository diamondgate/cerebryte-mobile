import Foundation
import XCTest

@testable import CerebryteCryptoCore

/// Replays provider-transcript.json: every call the core's tests made on the test providers with
/// fixed inputs, which CryptoKit must answer as they did. `npm run vectors:native` writes it; a
/// missing transcript fails rather than skips, so CI cannot pass without replaying it, and so does
/// one cut short: each outcome below has a floor, and every entry must make a comparison.
final class TranscriptTests: XCTestCase {
  /// The methods the transcript must hold at least one entry of.
  private static let methods: Set<String> = [
    "verify", "checkPublicKey", "checkEncapsulationKey", "sha256", "sha512", "aesGcmOpen",
    "decapsulationKeyFromSeed", "decapsulate", "setupRecipient",
  ]

  /// The fewest comparisons of each outcome, and of entries, the transcript must give: the counts
  /// it gave when these were set. A change to the core's tests that lowers one needs a reason.
  private static let floors: [String: Int] = [
    "verify true": 64, "verify false": 60, "checkPublicKey false": 11,
    "checkEncapsulationKey false": 21, "checkEncapsulationKey true": 16, "aesGcmOpen rejects": 4,
    "decapsulate bytes": 10, "decapsulationKeyFromSeed rejects": 4, "setupRecipient rejects": 14,
    "open null": 10, "open bytes": 62,
  ]
  private static let entryFloor = 467

  /// Comparisons made, by "method outcome", the outcome being what the entry recorded.
  private var compared: [String: Int] = [:]

  func testCryptoKitAnswersEveryCallAsTheTestProvidersDid() throws {
    let path = Fixtures.transcript.path
    guard FileManager.default.fileExists(atPath: path) else {
      return XCTFail("\(path) is missing: run npm run vectors:native from the repository root")
    }
    let entries = try XCTUnwrap(
      try Fixtures.object(at: Fixtures.transcript)["entries"] as? [[String: Any]])
    var counts: [String: Int] = [:]
    var comparedEntries = 0
    for (index, entry) in entries.enumerated() {
      let method = try XCTUnwrap(entry["method"] as? String, "entry \(index)")
      let before = compared.values.reduce(0, +)
      try replay(method, entry, "entry \(index), \(method)")
      if compared.values.reduce(0, +) > before { comparedEntries += 1 }
      counts[method, default: 0] += 1
    }
    XCTAssertEqual(Set(counts.keys), Self.methods)
    XCTAssertEqual(comparedEntries, entries.count, "entries that made no comparison")
    XCTAssertGreaterThanOrEqual(entries.count, Self.entryFloor, "entries")
    for (outcome, floor) in Self.floors.sorted(by: { $0.key < $1.key }) {
      XCTAssertGreaterThanOrEqual(compared[outcome, default: 0], floor, outcome)
    }
    let summary = compared.sorted { $0.key < $1.key }.map { "\($0.key) \($0.value)" }
    print("Replayed \(entries.count) transcript entries: \(summary.joined(separator: ", "))")
  }

  /// Counts one comparison of `method` against the recorded `outcome`.
  private func count(_ method: String, _ outcome: String) {
    compared["\(method) \(outcome)", default: 0] += 1
  }

  private func replay(_ method: String, _ entry: [String: Any], _ name: String) throws {
    func bytes(_ field: String) throws -> Data { try Data(base64: entry[field]) }
    func expectBool(_ answer: Bool) throws {
      let recorded = try XCTUnwrap(entry["result"] as? Bool, name)
      XCTAssertEqual(answer, recorded, name)
      count(method, "\(recorded)")
    }
    switch method {
    case "verify":
      try expectBool(
        CompositeSignature.verify(
          publicKey: try bytes("publicKey"), signature: try bytes("signature"),
          message: try bytes("message"), context: try bytes("context")))
    case "checkPublicKey":
      try expectBool(CompositeSignature.checkPublicKey(try bytes("publicKey")))
    case "checkEncapsulationKey":
      try expectBool(XWingKey.checkEncapsulationKey(try bytes("publicKey")))
    case "sha256":
      try expect(entry, name) { Hashes.sha256(try bytes("data")) }
    case "sha512":
      try expect(entry, name) { Hashes.sha512(try bytes("data")) }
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
      XCTAssertThrowsError(try setUp(), name)
      return count("setupRecipient", "rejects")
    }
    let context = try setUp()
    count("setupRecipient", "set up")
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
        count("open", "rejects")
      } else if step["result"] is NSNull {
        XCTAssertNil(try opening(), stepName)
        count("open", "null")
      } else {
        XCTAssertEqual(try opening(), try Data(base64: step["result"]), stepName)
        count("open", "bytes")
      }
    }
  }

  /// Checks `call` gives the entry's bytes, or throws if the entry rejects.
  private func expect(_ entry: [String: Any], _ name: String, _ call: () throws -> Data) throws {
    let method = try XCTUnwrap(entry["method"] as? String, name)
    if entry["rejects"] as? Bool == true {
      XCTAssertThrowsError(try call(), name)
      count(method, "rejects")
    } else {
      XCTAssertEqual(try call(), try Data(base64: entry["result"]), name)
      count(method, "bytes")
    }
  }
}
