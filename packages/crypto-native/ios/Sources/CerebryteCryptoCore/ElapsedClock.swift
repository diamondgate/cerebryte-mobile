import Darwin

/// A monotonic clock that keeps counting while the device sleeps, for the session client.
///
/// CLOCK_MONOTONIC_RAW reads mach_continuous_time(), which Apple documents as "a clock that
/// increments monotonically in tick units (starting at an arbitrary point), including while the
/// system is asleep". Apple's clock_gettime(3) says it tracks time "like CLOCK_MONOTONIC" but "is
/// unaffected by frequency or time adjustments", and that CLOCK_UPTIME_RAW, the clock of
/// mach_absolute_time(), is the same "but does not increment while the system is asleep".
///
/// CLOCK_MONOTONIC counts sleep too, but Apple's Libc computes it as gettimeofday() less the boot
/// time, so it has only microsecond resolution and is slewed with the wall clock.
/// ProcessInfo.systemUptime is "the amount of time the system has been awake", so it stops while
/// the device sleeps.
enum ElapsedClock {
  /// Milliseconds since an arbitrary origin, with a fractional part down to the nanosecond.
  static func milliseconds() -> Double {
    Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000
  }
}
