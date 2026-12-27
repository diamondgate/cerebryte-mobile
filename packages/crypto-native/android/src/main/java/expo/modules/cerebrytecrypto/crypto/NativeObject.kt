package expo.modules.cerebrytecrypto.crypto

/**
 * A BoringSSL object, a key or an HPKE context, held behind a lock, so calls from any thread take
 * effect one at a time and a release waits for the call under way. [name] is what a call after
 * release reports as released.
 */
internal class NativeObject(
  private var pointer: Long,
  private val name: String,
  private val free: (Long) -> Unit
) {
  /** Runs [body] with the object under the lock; throws once it is released. */
  fun <Result> use(body: (Long) -> Result): Result =
    synchronized(this) {
      if (pointer == 0L) throw CryptoFailure.Released(name)
      body(pointer)
    }

  /** Frees the object, which BoringSSL cleanses, so every later use throws. Idempotent. */
  fun release() =
    synchronized(this) {
      if (pointer != 0L) {
        free(pointer)
        pointer = 0L
      }
    }
}
