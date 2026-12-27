// What a session handshake shows of the responder's clock less the initiator's, from the engine's
// docs/spec/time.md ("Sessions"), matching its HandshakeClockOffset and HandshakeStart. The
// initiator reads its clock, in whole milliseconds, before it signs the hello, after its monotonic
// clock, and times the handshake on that monotonic clock to its check of the accept. The responder
// read its clock for the accept's whole-second issued_at somewhere in between, so the offset is
// strictly between issued_at x 1000 - hello - 1 - elapsed and issued_at x 1000 + 1000 - hello.

/** The clocks a handshake is signed, judged and timed by. */
export interface HandshakeClock {
  /** Unix time in milliseconds, as Date.now() returns. */
  now(): number;
  /**
   * Milliseconds on a monotonic clock, from any origin: it never steps, whatever the wall clock
   * does, and it keeps counting while the device sleeps or the app is suspended
   * (CLOCK_MONOTONIC_RAW on iOS, SystemClock.elapsedRealtime on Android).
   */
  elapsedMilliseconds(): number;
}

/** The responder's clock less the initiator's, in whole seconds, and how far off it may be. */
export interface HandshakeClockOffset {
  /** The midpoint of what the accept's time and the handshake's span allow, a half taken up. */
  readonly offsetSeconds: bigint;
  /** How far either way the offset may be from it, rounded up: at least 1. */
  readonly boundSeconds: bigint;
}

const INT64_MIN = -(2n ** 63n);
const INT64_MAX = 2n ** 63n - 1n;
const saturated = (value: bigint) =>
  value > INT64_MAX ? INT64_MAX : value < INT64_MIN ? INT64_MIN : value;
const sum = (a: bigint, b: bigint) => saturated(a + b);
const floorDivision = (dividend: bigint, divisor: bigint) =>
  dividend / divisor - (dividend % divisor !== 0n && dividend < 0n ? 1n : 0n);
const ceilingDivision = (dividend: bigint, divisor: bigint) =>
  dividend / divisor + (dividend % divisor !== 0n && dividend > 0n ? 1n : 0n);

/**
 * The offset the time.md formula gives, with the engine's saturating i64 arithmetic.
 *
 * @param helloAtMilliseconds - the initiator's clock before it signed the hello, whole Unix ms.
 * @param elapsedMilliseconds - its monotonic clock from then to the accept's check, rounded up.
 * @param acceptIssuedAt - the accept's issued_at, Unix seconds.
 */
export function handshakeClockOffset(
  helloAtMilliseconds: bigint,
  elapsedMilliseconds: bigint,
  acceptIssuedAt: bigint,
): HandshakeClockOffset {
  const issuedAt = saturated(acceptIssuedAt * 1000n);
  const elapsed = elapsedMilliseconds > 0n ? elapsedMilliseconds : 0n;
  // The hello was read at its whole millisecond or up to one later, and the check at most
  // `elapsed` after.
  const lowest = sum(sum(issuedAt, -helloAtMilliseconds), sum(-1n, -elapsed));
  const highest = sum(sum(issuedAt, 1000n), -helloAtMilliseconds);
  const offsetSeconds = floorDivision(sum(sum(lowest, highest), 1000n), 2000n);
  const center = saturated(offsetSeconds * 1000n);
  const furthest =
    sum(highest, -center) > sum(center, -lowest) ? sum(highest, -center) : sum(center, -lowest);
  return { offsetSeconds, boundSeconds: ceilingDivision(furthest, 1000n) };
}

/** When a handshake started: the monotonic reading, then the wall clock's whole millisecond. */
export interface HandshakeStart {
  readonly elapsedAtStart: number;
  readonly helloAtMilliseconds: bigint;
}

/** Reads the monotonic clock before the wall clock, so the time since is never measured short. */
export function handshakeStart(clock: HandshakeClock): HandshakeStart {
  const elapsedAtStart = monotonic(clock);
  return { elapsedAtStart, helloAtMilliseconds: wholeMilliseconds(clock.now()) };
}

/** The monotonic milliseconds since `start`, rounded up; none for a clock gone back. */
export function elapsedSince(start: HandshakeStart, clock: HandshakeClock): bigint {
  const elapsed = monotonic(clock) - start.elapsedAtStart;
  if (!(elapsed > 0)) return 0n;
  return Number.isFinite(elapsed) ? BigInt(Math.ceil(elapsed)) : INT64_MAX;
}

function monotonic(clock: HandshakeClock): number {
  const reading = clock.elapsedMilliseconds();
  if (typeof reading !== 'number')
    throw new TypeError('clock: elapsedMilliseconds() is not a number');
  return reading;
}

/** A clock reading floored to whole milliseconds, saturating outside i64; NaN as the earliest. */
function wholeMilliseconds(milliseconds: number): bigint {
  if (typeof milliseconds !== 'number') throw new TypeError('clock: now() is not a number');
  if (!Number.isFinite(milliseconds)) return milliseconds === Infinity ? INT64_MAX : INT64_MIN;
  return saturated(BigInt(Math.floor(milliseconds)));
}
