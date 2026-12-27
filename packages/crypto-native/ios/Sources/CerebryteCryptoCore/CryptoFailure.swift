import Foundation

/// Why a call was refused. The messages name the call and the rule, never a byte of the input.
enum CryptoFailure: LocalizedError, Equatable {
  /// An argument breaks the contract's bounds: the call and what was wrong.
  case invalidArgument(String)
  /// The key or context was released.
  case released(String)
  /// CryptoKit refused the operation.
  case refused(String)

  var errorDescription: String? {
    switch self {
    case .invalidArgument(let detail): detail
    case .released(let what): "\(what) is released"
    case .refused(let operation): "\(operation): refused by CryptoKit"
    }
  }
}
