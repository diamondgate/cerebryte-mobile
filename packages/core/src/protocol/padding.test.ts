import { describe, expect, it } from 'vitest';
import { toHex } from '../bytes';
import { BUCKET, pad, paddedLength, unpad } from './padding';

const filled = (length: number, value = 0x61) => new Uint8Array(length).fill(value);
const UNLIMITED = Number.MAX_SAFE_INTEGER;

/** A plaintext as given: the u32 length, then `rest` and zeros up to `total` bytes. */
function plaintext(length: number, rest: Uint8Array, total: number): Uint8Array {
  const bytes = new Uint8Array(total);
  new DataView(bytes.buffer).setUint32(0, length);
  bytes.set(rest, 4);
  return bytes;
}

describe('pad', () => {
  it.each([
    [0, 1024],
    [1, 1024],
    [1020, 1024],
    [1021, 2048],
    [2044, 2048],
    [2045, 3072],
  ])('pads %d bytes to %d', (length, padded) => {
    const payload = filled(length);
    const result = pad(payload, UNLIMITED);
    expect(result).toHaveLength(padded);
    expect(paddedLength(length)).toBe(padded);
    expect(result?.subarray(0, 4)).toEqual(
      Uint8Array.of(length >>> 24, length >>> 16, length >>> 8, length & 0xff),
    );
    expect(result?.subarray(4, 4 + length)).toEqual(payload);
    expect(result?.subarray(4 + length).every((byte) => byte === 0)).toBe(true);
  });

  it('refuses a payload whose padded length exceeds the maximum, and takes one that reaches it', () => {
    expect(pad(filled(1020), BUCKET)).toHaveLength(BUCKET);
    expect(pad(filled(1021), BUCKET)).toBeNull();
    expect(pad(filled(0), BUCKET - 1)).toBeNull();
  });

  it('copies the payload', () => {
    const payload = filled(3);
    const result = pad(payload, UNLIMITED);
    payload[0] = 0;
    expect(toHex(result?.subarray(4, 7) ?? new Uint8Array(0))).toBe('616161');
  });

  it('refuses a payload that is not a Uint8Array', () => {
    expect(() => pad([1, 2] as unknown as Uint8Array, UNLIMITED)).toThrow(TypeError);
  });
});

describe('unpad', () => {
  it.each([0, 1, 1020, 1021, 3000])('reverses pad for %d bytes', (length) => {
    const payload = filled(length, 0x62);
    expect(unpad(pad(payload, UNLIMITED) ?? new Uint8Array(0))).toEqual(payload);
  });

  it.each([
    ['an empty plaintext', new Uint8Array(0)],
    ['a plaintext shorter than the length', Uint8Array.of(0, 0, 0)],
    ['a length beyond the plaintext', plaintext(1021, new Uint8Array(0), 1024)],
    ['the largest length', plaintext(0xffffffff, new Uint8Array(0), 1024)],
    [
      'a nonzero last padding byte',
      (() => {
        const bytes = plaintext(7, filled(7), 1024);
        bytes[1023] = 1;
        return bytes;
      })(),
    ],
    [
      'a nonzero first padding byte',
      (() => {
        const bytes = plaintext(7, filled(7), 1024);
        bytes[11] = 1;
        return bytes;
      })(),
    ],
    ['padding longer than the shortest', plaintext(7, filled(7), 2048)],
    ['a plaintext that is no whole number of buckets', plaintext(7, filled(7), 1023)],
    ['one byte over a bucket', plaintext(7, filled(7), 1025)],
  ])('refuses %s', (_, bytes) => {
    expect(unpad(bytes)).toBeNull();
  });

  it('returns a copy', () => {
    const padded = pad(filled(2), UNLIMITED) ?? new Uint8Array(0);
    const payload = unpad(padded);
    padded[4] = 0;
    expect(payload).toEqual(filled(2));
  });

  it('refuses a plaintext that is not a Uint8Array', () => {
    expect(() => unpad(new Array(1024).fill(0) as unknown as Uint8Array)).toThrow(TypeError);
  });
});
