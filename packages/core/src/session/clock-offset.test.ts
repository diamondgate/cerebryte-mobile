import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/clock-offset.json' with { type: 'json' };
import { SessionClock } from '../../test/session-clock';
import { elapsedSince, handshakeClockOffset, handshakeStart } from './clock-offset';

const INT64_MAX = 2n ** 63n - 1n;
const INT64_MIN = -(2n ** 63n);

describe('clock-offset vectors, sessions', () => {
  const ran = new Set<string>();

  it.each(vector.sessions.map((c) => [c.name, c] as const))('%s', (name, c) => {
    expect(
      handshakeClockOffset(
        BigInt(c.hello_at_milliseconds),
        BigInt(c.elapsed_milliseconds),
        BigInt(c.accept_issued_at),
      ),
    ).toEqual({ offsetSeconds: BigInt(c.offset_seconds), boundSeconds: BigInt(c.bound_seconds) });
    ran.add(name);
  });

  it('ran every sessions case', () => {
    expect(vector.sessions).toHaveLength(6);
    expect(ran).toEqual(new Set(vector.sessions.map((c) => c.name)));
  });
});

describe('handshakeClockOffset', () => {
  it('takes a negative elapsed time as none', () => {
    expect(handshakeClockOffset(1_800_000_000_000n, -5n, 1_800_000_000n)).toEqual(
      handshakeClockOffset(1_800_000_000_000n, 0n, 1_800_000_000n),
    );
  });

  it('saturates as the engine does, never throwing', () => {
    const far = handshakeClockOffset(INT64_MIN + 1n, INT64_MAX, INT64_MAX);
    expect(typeof far.offsetSeconds).toBe('bigint');
    expect(far.boundSeconds).toBeGreaterThan(0n);
    // issued_at x 1000 saturates, and so does every sum after it.
    expect(handshakeClockOffset(0n, 0n, INT64_MAX).offsetSeconds).toBe(INT64_MAX / 2000n);
  });
});

describe('handshake timing', () => {
  it('times the handshake on the monotonic clock, rounded up, whatever the wall clock does', () => {
    const clock = new SessionClock(1_800_000_000n);
    clock.milliseconds += 0.75;
    const start = handshakeStart(clock);
    expect(start.helloAtMilliseconds).toBe(1_800_000_000_000n);
    clock.elapsed += 2.25;
    clock.milliseconds -= 3_600_000;
    expect(elapsedSince(start, clock)).toBe(3n);
    clock.elapsed = -10;
    expect(elapsedSince(start, clock)).toBe(0n);
  });

  it('refuses a clock that answers no number', () => {
    const clock = new SessionClock(0n);
    const start = handshakeStart(clock);
    clock.elapsedMilliseconds = () => '1' as unknown as number;
    expect(() => elapsedSince(start, clock)).toThrow(TypeError);
  });
});
