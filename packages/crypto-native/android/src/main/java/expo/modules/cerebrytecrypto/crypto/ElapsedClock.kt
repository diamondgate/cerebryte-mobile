package expo.modules.cerebrytecrypto.crypto

import android.os.SystemClock

/** A monotonic clock that keeps counting while the device sleeps, for the session client. */
object ElapsedClock {
  /**
   * Milliseconds since boot, sleep included, with a fractional part down to the nanosecond. This is
   * SystemClock.elapsedRealtime, read through elapsedRealtimeNanos so no fraction is cut off.
   */
  fun milliseconds(): Double = SystemClock.elapsedRealtimeNanos() / 1_000_000.0
}
