import { describe, expect, it } from 'vitest';
import { concatBytes, equalBytes, fromHex, Reader, toHex } from './bytes';

const bytes = (...values: number[]) => Uint8Array.from(values);

describe('hex', () => {
  it('round-trips every byte value', () => {
    const all = Uint8Array.from({ length: 256 }, (_, index) => index);
    expect(fromHex(toHex(all))).toEqual(all);
  });

  it('encodes lowercase with leading zeros', () => {
    expect(toHex(bytes(0x00, 0x0a, 0xff))).toBe('000aff');
    expect(toHex(bytes())).toBe('');
    expect(fromHex('')).toEqual(bytes());
  });

  it.each(['0', 'abc', 'AB', 'aB', '0g', '0x00', ' 00', '00 ', '00\n', '-1', '+1'])(
    'rejects %j',
    (text) => {
      expect(() => fromHex(text)).toThrow(SyntaxError);
    },
  );
});

describe('concatBytes', () => {
  it('joins parts in order into a copy', () => {
    const first = bytes(1, 2);
    const joined = concatBytes(first, bytes(), bytes(3));
    first[0] = 9;
    expect(joined).toEqual(bytes(1, 2, 3));
  });

  it('accepts no parts', () => {
    expect(concatBytes()).toEqual(bytes());
  });
});

describe('equalBytes', () => {
  it('compares content and length', () => {
    expect(equalBytes(bytes(1, 2), bytes(1, 2))).toBe(true);
    expect(equalBytes(bytes(), bytes())).toBe(true);
    expect(equalBytes(bytes(1, 2), bytes(1, 3))).toBe(false);
    expect(equalBytes(bytes(0, 2), bytes(1, 2))).toBe(false);
    expect(equalBytes(bytes(1), bytes(1, 0))).toBe(false);
  });
});

describe('Reader', () => {
  const malformed = () => new Error('malformed');
  const reader = (hex: string) => new Reader(fromHex(hex), malformed);

  it('reads big-endian integers', () => {
    const input = reader('ff' + '0102' + '80000000' + 'ffffffffffffffff' + 'fffffffffffffffe');
    expect(input.u8()).toBe(255);
    expect(input.u16()).toBe(0x0102);
    expect(input.u32()).toBe(0x80000000);
    expect(input.u64()).toBe(0xffffffffffffffffn);
    expect(input.atEnd).toBe(false);
    expect(input.i64()).toBe(-2n);
    expect(input.atEnd).toBe(true);
  });

  it('reads a u32-length-prefixed field', () => {
    const input = reader('00000002abcd');
    expect(input.long()).toEqual(bytes(0xab, 0xcd));
    expect(input.atEnd).toBe(true);
  });

  it.each([
    ['u8', ''],
    ['u16', '00'],
    ['u32', '000000'],
    ['u64', '00000000000000'],
    ['i64', '00000000000000'],
    ['long', '00000002ab'],
    ['long', 'ffffffff'],
  ] as const)('throws the parser error when %s runs out of %j', (method, hex) => {
    expect(() => reader(hex)[method]()).toThrow('malformed');
  });

  it.each([-1, 0.5, Number.NaN, 3])('refuses to read %d bytes of 2', (count) => {
    expect(() => reader('0000').bytes(count)).toThrow('malformed');
  });

  it('does not advance on a failed read', () => {
    const input = reader('0001');
    expect(() => input.u32()).toThrow('malformed');
    expect(input.u16()).toBe(1);
  });

  it('returns copies, even from a Buffer-like view', () => {
    class View extends Uint8Array {
      override slice(start?: number, end?: number) {
        return this.subarray(start, end) as Uint8Array<ArrayBuffer>;
      }
    }
    const source = View.from([1, 2]);
    const read = new Reader(source, malformed).bytes(2);
    source[0] = 9;
    expect(read).toEqual(bytes(1, 2));
  });
});
