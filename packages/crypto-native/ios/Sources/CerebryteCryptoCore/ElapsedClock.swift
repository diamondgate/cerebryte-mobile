import Darwin

/// A monotonic clock that keeps counting while the device sleeps, for the session client.
///
/// Apple's clock_gettime(3) says CLOCK_MONOTONIC "will continue to increment while the system is
/// asleep", while CLOCK_UPTIME_RAW, the clock of mach_absolute_time(), "does not increment while
/// the system is asleep". ProcessInfo.systemUptime is likewise "the amount of time the system has
/// been awake", so neither of those would do.
enum ElapsedClock {
  /// Milliseconds since an arbitrary origin, with a fractional part down to the nanosecond.
  static func milliseconds() -> Double {
    Double(clock_gettime_nsec_np(CLOCK_MONOTONIC)) / 1_000_000
  }
}
