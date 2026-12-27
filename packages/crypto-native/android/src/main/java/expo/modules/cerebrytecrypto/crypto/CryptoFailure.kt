package expo.modules.cerebrytecrypto.crypto

/** Why a call was refused. The messages name the call and the rule, never a byte of the input. */
sealed class CryptoFailure(message: String) : Exception(message) {
  /** An argument breaks the contract's bounds: the call and what was wrong. */
  class InvalidArgument(detail: String) : CryptoFailure(detail)

  /** The key or context was released. */
  class Released(what: String) : CryptoFailure("$what is released")

  /** BoringSSL refused the operation. */
  class Refused(operation: String) : CryptoFailure("$operation: refused by BoringSSL")
}
