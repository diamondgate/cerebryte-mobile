import { describe, expect, it } from 'vitest';
import { checkedReason, RequestNotSent, UNRECOGNIZED_REASON } from './carrier';

describe('checkedReason', () => {
  it.each(['session_unknown', 'a', 'frame_refused', 'a1_b2', `a${'b'.repeat(63)}`])(
    'takes %s',
    (reason) => {
      expect(checkedReason(reason)).toBe(reason);
    },
  );

  it.each([
    ['empty', ''],
    ['65 characters', `a${'b'.repeat(64)}`],
    ['upper case', 'Session_unknown'],
    ['a leading digit', '1reason'],
    ['a leading underscore', '_reason'],
    ['a line break', 'reason\nforged'],
    ['a space', 'two words'],
    ['an escape', 'reason\u001b[2J'],
    ['non-ASCII', 'raison_é'],
    ['a hyphen', 'frame-refused'],
  ])('refuses %s', (_, reason) => {
    expect(checkedReason(reason)).toBe(UNRECOGNIZED_REASON);
  });

  it('refuses anything but a string', () => {
    for (const reason of [undefined, null, 7, ['a'], { reason: 'a' }]) {
      expect(checkedReason(reason)).toBe(UNRECOGNIZED_REASON);
    }
  });
});

describe('RequestNotSent', () => {
  it('keeps what caused it', () => {
    const cause = new Error('connection refused');
    const error = new RequestNotSent({ cause });
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe('RequestNotSent');
    expect(error.cause).toBe(cause);
  });
});
