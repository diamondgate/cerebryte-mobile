import Foundation
import Synchronization
import XCTest

@testable import CerebryteCryptoCore

/// HPKE against what the engine sealed with CryptoKit (sealed-box.json and session.json), and
/// round trips, the sequence rules and release.
final class HpkeTests: XCTestCase {
  // MARK: The engine's sealed boxes

  /// Reads the box layout of docs/spec/sealed-box.md, enough to open it.
  private struct Box {
    struct Recipient {
      let id: Data
      let prekeyID: Data
      let encapsulation: Data
      let wrappedKey: Data
    }
    let recipients: [Recipient]
    let header: Data
    let content: Data

    init(_ bytes: Data) throws {
      var reader = Reader(bytes)
      _ = try reader.read(4)  // version and suite
      let count = try reader.byte()
      var recipients: [Recipient] = []
      for _ in 0..<count {
        let id = try reader.read(Int(try reader.byte()))
        let prekeyID = try reader.read(16)
        let encapsulation = try reader.long()
        recipients.append(
          Recipient(
            id: id, prekeyID: prekeyID, encapsulation: encapsulation, wrappedKey: try reader.long())
        )
      }
      self.recipients = recipients
      header = bytes.prefix(reader.offset)
      content = try reader.long()
      XCTAssertTrue(reader.atEnd)
    }
  }

  /// The payload of the box `name` opened as `recipient`, or nil if the wrap does not open.
  private func openBox(_ name: String, as recipient: String) throws -> Data? {
    let vectors = try Fixtures.engine("sealed-box.json")
    let objects = try XCTUnwrap(vectors["objects"] as? [String: String])
    let opener = try XCTUnwrap(vectors["opener"] as? [String: Any])
    let binding = try Data(hex: opener["binding_encoding"])
    let prekeys = try XCTUnwrap(opener["prekeys"] as? [[String: Any]])
    let seed = try Data(
      base64: try XCTUnwrap(prekeys.first { $0["node"] as? String == recipient })["seed"])
    let box = try Box(try Data(base64: objects[name]))
    let entry = try XCTUnwrap(box.recipients.first { $0.id == Data(recipient.utf8) })
    let wrapContext = binding + Data([UInt8(entry.id.count)]) + entry.id + entry.prekeyID

    let context = try Hpke.setupRecipient(
      key: try XWingKey.fromSeed(seed), encapsulation: entry.encapsulation, info: wrapContext)
    guard let contentKey = try context.open(entry.wrappedKey, authenticating: wrapContext) else {
      return nil
    }
    let plaintext = try AesGcm.open(
      key: contentKey, nonce: box.content.prefix(12), ciphertext: box.content.dropFirst(12),
      additionalData: binding + Hashes.sha256(box.header))
    var reader = Reader(plaintext)
    let length = try reader.read(4).reduce(0) { $0 << 8 | Int($1) }
    return try reader.read(length)
  }

  func testOpensTheEngineSealedBoxes() throws {
    let payload = try Data(
      base64: "eyJ0YXNrIjp7ImV4aXRfY29kZSI6MCwia2luZCI6ImRpYWdub3N0aWMiLCJydW5fc2Vjb25kcyI6NX19")
    XCTAssertEqual(try openBox("single", as: "node-00"), payload)
    XCTAssertEqual(try openBox("pair-second", as: "node-01"), payload)
    XCTAssertEqual(try openBox("sixteen-first", as: "node-00"), payload)
  }

  func testOpensNothingOfAFlippedWrap() throws {
    XCTAssertNil(try openBox("wrap-flipped", as: "node-00"))
  }

  // MARK: The engine's session frames

  private struct Frame {
    let header: Data
    let encapsulation: Data?
    let ciphertext: Data

    init(_ bytes: Data, finish: Bool) throws {
      var reader = Reader(bytes)
      header = try reader.read(23)
      encapsulation = finish ? try reader.long() : nil
      ciphertext = try reader.long()
      XCTAssertTrue(reader.atEnd)
    }
  }

  private func sessionFrames() throws -> (objects: [String: String], info: Data, seed: Data) {
    let vectors = try Fixtures.engine("session.json")
    let handshake = try XCTUnwrap(vectors["handshake"] as? [String: Any])
    return (
      try XCTUnwrap(vectors["objects"] as? [String: String]), try Data(hex: handshake["i2r_info"]),
      try Data(base64: vectors["kr_seed"])
    )
  }

  func testOpensTheEngineSessionFramesAndAWrongSequenceLeavesTheContextAsItWas() throws {
    let (objects, info, seed) = try sessionFrames()
    let finish = try Frame(try Data(base64: objects["finish"]), finish: true)
    let first = try Frame(try Data(base64: objects["request-1"]), finish: false)
    let second = try Frame(try Data(base64: objects["request-2"]), finish: false)
    let context = try Hpke.setupRecipient(
      key: try XWingKey.fromSeed(seed), encapsulation: try XCTUnwrap(finish.encapsulation),
      info: info)

    // Sealed at sequence numbers 1 and 2, so nothing opens at 0 and the context stays at 0.
    XCTAssertNil(try context.open(first.ciphertext, authenticating: first.header))
    XCTAssertNil(try context.open(second.ciphertext, authenticating: second.header))
    XCTAssertNil(try context.open(finish.ciphertext.dropLast(), authenticating: finish.header))
    XCTAssertNil(try context.open(Data(count: 15), authenticating: finish.header))
    XCTAssertNotNil(try context.open(finish.ciphertext, authenticating: finish.header))
    // The same frame again is at the wrong sequence number now.
    XCTAssertNil(try context.open(finish.ciphertext, authenticating: finish.header))
    XCTAssertNil(try context.open(first.ciphertext, authenticating: second.header))
    XCTAssertNotNil(try context.open(first.ciphertext, authenticating: first.header))
    XCTAssertNotNil(try context.open(second.ciphertext, authenticating: second.header))
  }

  func testOpensNothingOfAFlippedFinish() throws {
    let (objects, info, seed) = try sessionFrames()
    let flipped = try Frame(try Data(base64: objects["finish-flipped"]), finish: true)
    let context = try Hpke.setupRecipient(
      key: try XWingKey.fromSeed(seed), encapsulation: try XCTUnwrap(flipped.encapsulation),
      info: info)
    XCTAssertNil(try context.open(flipped.ciphertext, authenticating: flipped.header))
  }

  func testRefusesAnEncapsulationWhoseX25519PartIsOfLowOrder() throws {
    let (objects, info, seed) = try sessionFrames()
    let refused = try Frame(try Data(base64: objects["finish-encapsulation-refused"]), finish: true)
    let encapsulation = try XCTUnwrap(refused.encapsulation)
    XCTAssertEqual(encapsulation, Data(count: XWingKey.encapsulationCount))
    XCTAssertThrowsError(
      try Hpke.setupRecipient(
        key: try XWingKey.fromSeed(seed), encapsulation: encapsulation, info: info))
  }

  // MARK: Round trips

  private let info = Data("cerebryte/test/info".utf8)

  private func pair() throws -> (sender: HpkeSenderContext, recipient: HpkeRecipientContext) {
    let key = try XWingKey.generate()
    let sender = try Hpke.setupSender(recipientPublicKey: key.publicKey, info: info)
    let recipient = try Hpke.setupRecipient(
      key: key, encapsulation: sender.encapsulation, info: info)
    return (sender, recipient)
  }

  func testOpensWhatItSealsInOrder() throws {
    let (sender, recipient) = try pair()
    XCTAssertEqual(sender.encapsulation.count, XWingKey.encapsulationCount)
    let messages = (0..<4).map { Data("message \($0)".utf8) }
    let ciphertexts = try messages.map { try sender.seal($0, authenticating: Data("aad".utf8)) }
    XCTAssertEqual(ciphertexts[0].count, messages[0].count + 16)
    XCTAssertNil(try recipient.open(ciphertexts[1], authenticating: Data("aad".utf8)))
    XCTAssertNil(try recipient.open(ciphertexts[0], authenticating: Data("other".utf8)))
    for (message, ciphertext) in zip(messages, ciphertexts) {
      XCTAssertEqual(try recipient.open(ciphertext, authenticating: Data("aad".utf8)), message)
    }
  }

  func testSealsAndOpensEmptyMessages() throws {
    let (sender, recipient) = try pair()
    let ciphertext = try sender.seal(Data(), authenticating: Data())
    XCTAssertEqual(ciphertext.count, 16)
    XCTAssertEqual(try recipient.open(ciphertext, authenticating: Data()), Data())
  }

  func testOpensNothingUnderAnotherInfo() throws {
    let key = try XWingKey.generate()
    let sender = try Hpke.setupSender(recipientPublicKey: key.publicKey, info: info)
    let recipient = try Hpke.setupRecipient(
      key: key, encapsulation: sender.encapsulation, info: Data("other".utf8))
    XCTAssertNil(
      try recipient.open(try sender.seal(Data([1]), authenticating: Data()), authenticating: Data())
    )
  }

  func testEncapsulatesFreshlyEachTime() throws {
    let key = try XWingKey.generate()
    let first = try Hpke.setupSender(recipientPublicKey: key.publicKey, info: info)
    let second = try Hpke.setupSender(recipientPublicKey: key.publicKey, info: info)
    XCTAssertNotEqual(first.encapsulation, second.encapsulation)
  }

  func testSetsUpNoSenderToAKeyThatFailsTheCheck() throws {
    let key = try XWingKey.generate()
    for publicKey in [Data(), key.publicKey.dropLast(), Data(count: XWingKey.publicKeyCount)] {
      XCTAssertThrowsError(try Hpke.setupSender(recipientPublicKey: Data(publicKey), info: info))
    }
  }

  func testRefusesAnEncapsulationThatIsNot1120Bytes() throws {
    let key = try XWingKey.generate()
    for count in [0, 1119, 1121] {
      XCTAssertThrowsError(
        try Hpke.setupRecipient(key: key, encapsulation: Data(count: count), info: info))
    }
  }

  /// The native lock: seals from many threads at once each take their own sequence number, so
  /// every ciphertext opens exactly once, in some order.
  func testSealsFromManyThreadsTakeOneSequenceNumberEach() throws {
    let (sender, recipient) = try pair()
    let count = 64
    let sealed = Mutex<[Data]>([])
    DispatchQueue.concurrentPerform(iterations: count) { index in
      if let ciphertext = try? sender.seal(Data([UInt8(index)]), authenticating: Data()) {
        sealed.withLock { $0.append(ciphertext) }
      }
    }
    var remaining = sealed.withLock { $0 }
    XCTAssertEqual(remaining.count, count)
    var opened = Set<Data>()
    while !remaining.isEmpty {
      let next = try XCTUnwrap(
        try remaining.firstIndex { try recipient.open($0, authenticating: Data()) != nil },
        "no ciphertext opens at the next sequence number")
      opened.insert(remaining.remove(at: next))
    }
    XCTAssertEqual(opened.count, count)
  }

  // MARK: Release

  func testReleaseDropsEachContextSoEveryLaterCallThrows() throws {
    let (sender, recipient) = try pair()
    let ciphertext = try sender.seal(Data([1]), authenticating: Data())
    sender.release()
    sender.release()
    XCTAssertThrowsError(try sender.seal(Data([2]), authenticating: Data())) { error in
      XCTAssertEqual(error as? CryptoFailure, .released("The HPKE context"))
    }
    recipient.release()
    recipient.release()
    XCTAssertThrowsError(try recipient.open(ciphertext, authenticating: Data())) { error in
      XCTAssertEqual(error as? CryptoFailure, .released("The HPKE context"))
    }
  }

  func testAContextOutlivesTheReleaseOfItsKey() throws {
    let key = try XWingKey.generate()
    let sender = try Hpke.setupSender(recipientPublicKey: key.publicKey, info: info)
    let recipient = try Hpke.setupRecipient(
      key: key, encapsulation: sender.encapsulation, info: info)
    key.release()
    let ciphertext = try sender.seal(Data([1]), authenticating: Data())
    XCTAssertEqual(try recipient.open(ciphertext, authenticating: Data()), Data([1]))
  }
}

/// Big-endian reads that throw when the bytes run out.
struct Reader {
  private let bytes: Data
  private(set) var offset = 0

  init(_ bytes: Data) { self.bytes = Data(bytes) }

  var atEnd: Bool { offset == bytes.count }

  mutating func read(_ count: Int) throws -> Data {
    guard count >= 0, count <= bytes.count - offset else { throw ShortRead() }
    defer { offset += count }
    return bytes.subdata(in: offset..<offset + count)
  }

  mutating func byte() throws -> UInt8 { try read(1)[0] }

  /// u32 length, then the bytes.
  mutating func long() throws -> Data {
    try read(Int(try read(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }))
  }

  private struct ShortRead: Error {}
}
