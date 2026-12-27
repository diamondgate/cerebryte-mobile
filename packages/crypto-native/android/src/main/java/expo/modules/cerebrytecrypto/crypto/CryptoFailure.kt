package expo.modules.cerebrytecrypto.crypto

/** Why a call was refused. The messages name the call and the rule, never a byte of the input. */
sealed class CryptoFailure(message: String, cause: Throwable? = null) : Exception(message, cause) {
  /** An argument breaks the contract's bounds: the call and what was wrong. */
  class InvalidArgument(detail: String) : CryptoFailure(detail)

  /** The key or context was released. */
  class Released(what: String) : CryptoFailure("$what is released")

  /** BoringSSL refused the operation. */
  class Refused(operation: String) : CryptoFailure("$operation: refused by BoringSSL")

  /**
   * The Android Keystore could not make the key in secure hardware, and nothing is made in its
   * place: the call and what was missing.
   */
  class HardwareUnavailable(detail: String) : CryptoFailure(detail)

  /** No signing key is stored under the id: the call. */
  class NotFound(operation: String) :
    CryptoFailure("$operation: no signing key is stored under that id")

  /** The stored item is not a signing key this module wrote, or was changed since: the call. */
  class Unrecognized(operation: String) :
    CryptoFailure("$operation: the stored item is not a signing key this module wrote")

  /**
   * A stored signing key's Android Keystore keys are gone, so it can never sign again, and no key
   * is made in its place: the call.
   */
  class KeystoreKeyMissing(operation: String) :
    CryptoFailure("$operation: the signing key's Android Keystore keys are missing")

  /** The device has not been unlocked since it started, so no signing key is readable: the call. */
  class Locked(operation: String) :
    CryptoFailure("$operation: the device has not been unlocked since it started")

  /** The app's storage could not read or write a record: the call, and the exception. */
  class Storage(operation: String, cause: Throwable) :
    CryptoFailure("$operation: the signing key's record could not be read or written", cause)

  /** The Android Keystore refused the operation: the call, and the Keystore's own exception. */
  class Keystore(operation: String, cause: Throwable) :
    CryptoFailure("$operation: refused by the Android Keystore", cause)
}
