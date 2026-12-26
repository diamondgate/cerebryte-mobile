// A manual wall clock with a monotonic clock beside it, for the session tests.
import type { HandshakeClock } from '../src/session/clock-offset';
import { ManualClock } from './signed-object.fixtures';

export class SessionClock extends ManualClock implements HandshakeClock {
  /** The monotonic clock, in milliseconds from any origin. */
  elapsed = 0;

  elapsedMilliseconds(): number {
    return this.elapsed;
  }

  /** Moves both clocks on, as time passing does. */
  advance(milliseconds: number): void {
    this.milliseconds += milliseconds;
    this.elapsed += milliseconds;
  }
}
