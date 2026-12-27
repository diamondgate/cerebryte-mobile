import CryptoKit
import Foundation
import Synchronization

/// HPKE (RFC 9180) base mode in the suite of the engine's sealed boxes and sessions: X-Wing (KEM
/// 0x647a), HKDF-SHA256 and AES-256-GCM, all CryptoKit's.
enum Hpke {
  static let ciphersuite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256

  /// RFC 9180 SetupBaseS to `recipientPublicKey` under `info`. Throws unless HPKE will
  /// encapsulate to the key (`XWingKey.checkEncapsulationKey`).
  static func setupSender(recipientPublicKey: Data, info: Data) throws -> HpkeSenderContext {
    guard let publicKey = XWingKey.encapsulationKey(Data(recipientPublicKey)) else {
      throw CryptoFailure.invalidArgument(
        "setupSender: not a key HPKE will encapsulate to")
    }
    do {
      let sender = try HPKE.Sender(
        recipientKey: publicKey, ciphersuite: ciphersuite, info: Data(info))
      return HpkeSenderContext(sender)
    } catch {
      throw CryptoFailure.refused("setupSender")
    }
  }

  /// RFC 9180 SetupBaseR for `encapsulation` under `info`. Throws for an encapsulation that is
  /// not 1120 bytes or that CryptoKit refuses, and once `key` is released.
  static func setupRecipient(
    key: XWingKey, encapsulation: Data, info: Data
  ) throws -> HpkeRecipientContext {
    guard encapsulation.count == XWingKey.encapsulationCount else {
      throw CryptoFailure.invalidArgument("setupRecipient: the encapsulation is not 1120 bytes")
    }
    return try key.withPrivateKey("setupRecipient") { privateKey in
      HpkeRecipientContext(
        try HPKE.Recipient(
          privateKey: privateKey, ciphersuite: ciphersuite, info: Data(info),
          encapsulatedKey: Data(encapsulation)))
    }
  }
}

/// An HPKE sending context: its key and sequence number, behind a lock, so calls from any thread
/// take effect one at a time. Release drops the context, erasing what the platform allows.
final class HpkeSenderContext: Sendable {
  /// The 1120-byte encapsulation, sent to the recipient.
  let encapsulation: Data
  private let sender: Mutex<HPKE.Sender?>

  fileprivate init(_ sender: HPKE.Sender) {
    encapsulation = sender.encapsulatedKey
    self.sender = Mutex(sender)
  }

  /// Seals `plaintext` at the sequence number, then moves it on by one. Seals on a copy and keeps
  /// the copy only once sealing succeeds, so a refusal, such as the sequence being used up, leaves
  /// the context as it was.
  func seal(_ plaintext: Data, authenticating additionalData: Data) throws -> Data {
    try sender.withLock { sender in
      guard var next = sender else { throw CryptoFailure.released("The HPKE context") }
      do {
        let ciphertext = try next.seal(Data(plaintext), authenticating: Data(additionalData))
        sender = next
        return ciphertext
      } catch {
        throw CryptoFailure.refused("seal")
      }
    }
  }

  /// Drops the context, so every later seal throws. Idempotent.
  func release() {
    sender.withLock { $0 = nil }
  }
}

/// An HPKE receiving context: its key and sequence number, behind a lock, so calls from any thread
/// take effect one at a time. Release drops the context, erasing what the platform allows.
final class HpkeRecipientContext: Sendable {
  private let recipient: Mutex<HPKE.Recipient?>

  fileprivate init(_ recipient: HPKE.Recipient) {
    self.recipient = Mutex(recipient)
  }

  /// The plaintext of `ciphertext` sealed at the sequence number, having moved it on by one, or nil
  /// having left the context as it was: a wrong tag, a ciphertext shorter than the tag or one
  /// sealed at another sequence number. HPKE.Recipient is a value, so it opens a copy and keeps the
  /// copy only once the ciphertext opens: whatever CryptoKit does to a recipient whose open fails,
  /// a failed open cannot move the sequence. Throws only once the context is released.
  func open(_ ciphertext: Data, authenticating additionalData: Data) throws -> Data? {
    try recipient.withLock { recipient in
      guard var next = recipient else { throw CryptoFailure.released("The HPKE context") }
      guard let plaintext = try? next.open(Data(ciphertext), authenticating: Data(additionalData))
      else { return nil }
      recipient = next
      return plaintext
    }
  }

  /// Drops the context, so every later open throws. Idempotent.
  func release() {
    recipient.withLock { $0 = nil }
  }
}
