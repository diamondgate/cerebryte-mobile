import Foundation

/// Why a call was refused. The messages name the call and the rule, never a byte of the input.
enum CryptoFailure: LocalizedError, Equatable {
  /// An argument breaks the contract's bounds: the call and what was wrong.
  case invalidArgument(String)
  /// The key or context was released.
  case released(String)
  /// CryptoKit refused the operation.
  case refused(String)
  /// The Secure Enclave could not make the key, and nothing is made in its place: the call and
  /// what was missing.
  case hardwareUnavailable(String)
  /// No signing key is stored under the id: the call.
  case notFound(String)
  /// The stored item is not a signing key this module wrote: the call.
  case unrecognized(String)
  /// The Keychain refused the operation: the call and its status.
  case keychain(String, OSStatus)

  var errorDescription: String? {
    switch self {
    case .invalidArgument(let detail): detail
    case .released(let what): "\(what) is released"
    case .refused(let operation): "\(operation): refused by CryptoKit"
    case .hardwareUnavailable(let detail): detail
    case .notFound(let operation): "\(operation): no signing key is stored under that id"
    case .unrecognized(let operation):
      "\(operation): the stored item is not a signing key this module wrote"
    case .keychain(let operation, let status):
      "\(operation): the Keychain failed with status \(status)"
    }
  }
}
