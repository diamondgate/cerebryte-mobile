import { describe, expect, it } from 'vitest';
import {
  concatBytes,
  copyBytes,
  equalBytes,
  fromBase64Strict,
  fromHex,
  Reader,
  toBase64,
  toHex,
  Writer,
} from './bytes';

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

describe('copyBytes', () => {
  it('copies a Uint8Array, so later changes to the source do not show', () => {
    const source = bytes(1, 2);
    const copy = copyBytes(source, 'input');
    source[0] = 9;
    expect(copy).toEqual(bytes(1, 2));
  });

  it('copies a Uint8Array subclass that slices to a view', () => {
    class View extends Uint8Array {
      override slice(start?: number, end?: number) {
        return this.subarray(start, end) as Uint8Array<ArrayBuffer>;
      }
    }
    const source = View.from([1, 2]);
    const copy = copyBytes(source, 'input');
    source[0] = 9;
    expect(copy).toEqual(bytes(1, 2));
  });

  it.each([
    ['an ArrayBuffer', new ArrayBuffer(2)],
    ['a DataView', new DataView(new ArrayBuffer(2))],
    ['a Uint16Array', new Uint16Array(2)],
    ['an array', [1, 2]],
    ['a string', 'ab'],
  ])('refuses %s', (_, value) => {
    expect(() => copyBytes(value as unknown as Uint8Array, 'input')).toThrow(
      new TypeError('input is not a Uint8Array'),
    );
  });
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

  it('reads a u8-length-prefixed field', () => {
    const input = reader('02abcd00');
    expect(input.short()).toEqual(bytes(0xab, 0xcd));
    expect(input.short()).toEqual(bytes());
    expect(input.atEnd).toBe(true);
  });

  it.each([
    ['u8', ''],
    ['u16', '00'],
    ['u32', '000000'],
    ['u64', '00000000000000'],
    ['i64', '00000000000000'],
    ['short', ''],
    ['short', '02ab'],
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
    expect(input.offset).toBe(0);
    expect(input.u16()).toBe(1);
    expect(input.offset).toBe(2);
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

describe('base64', () => {
  const ascii = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));
  const { btoa } = globalThis as unknown as { btoa(data: string): string };

  // RFC 4648 section 10.
  it.each([
    ['', ''],
    ['f', 'Zg=='],
    ['fo', 'Zm8='],
    ['foo', 'Zm9v'],
    ['foob', 'Zm9vYg=='],
    ['fooba', 'Zm9vYmE='],
    ['foobar', 'Zm9vYmFy'],
  ])('encodes and decodes %j as %j', (data, text) => {
    expect(toBase64(ascii(data))).toBe(text);
    expect(fromBase64Strict(text)).toEqual(ascii(data));
  });

  it('agrees with btoa and round-trips every byte value at every length mod 3', () => {
    const all = Uint8Array.from({ length: 256 }, (_, index) => index);
    for (const length of [253, 254, 255, 256]) {
      const data = all.subarray(0, length);
      const text = toBase64(data);
      expect(text).toBe(btoa(String.fromCharCode(...data)));
      expect(fromBase64Strict(text)).toEqual(data);
    }
  });

  it.each([
    ['a length that is no multiple of 4', 'Zg='],
    ['no padding', 'Zg'],
    ['nonzero bits under two padding characters', 'Zh=='],
    ['nonzero bits under one padding character', 'Zm9='],
    ['three padding characters', 'Z==='],
    ['only padding', '===='],
    ['padding before the end', 'Zg==Zm9v'],
    ['a character after padding', 'Zg=a'],
    ['a leading space', ' Zg=='],
    ['a trailing newline', 'Zg==\n'],
    ['a space inside', 'Zm 9v'],
    ['the URL-safe alphabet', '-_-_'],
    ['a character outside ASCII', 'Zm9\u00e9'],
  ])('refuses %s', (_, text) => {
    expect(fromBase64Strict(text)).toBeNull();
  });

  // The engine's signed-object.md, "Base64": the byte 1 is AQ==, and 0xfb 0xff is +/8=.
  it('takes only the spellings signed-object.md names as canonical', () => {
    expect(fromBase64Strict('AQ==')).toEqual(Uint8Array.of(1));
    expect(fromBase64Strict('+/8=')).toEqual(Uint8Array.of(0xfb, 0xff));
    for (const text of ['AR==', 'AQ', 'AQ===', 'AQ==\n', 'AQ\n==', 'AQ==\r\n', '-_8=', '+_8=']) {
      expect(fromBase64Strict(text)).toBeNull();
    }
  });

  it.each([null, undefined, 1, ascii('Zg==')])('refuses %j, which is not a string', (value) => {
    expect(fromBase64Strict(value)).toBeNull();
  });
});

describe('Writer', () => {
  it('writes big-endian integers and length-prefixed bytes that Reader reads back', () => {
    const data = new Writer()
      .u8(0xfe)
      .u16(0x1234)
      .u32(0xdeadbeef)
      .short(bytes(1, 2))
      .long(bytes(3))
      .bytes(bytes(4, 5))
      .toBytes();
    expect(toHex(data)).toBe('fe1234deadbeef020102000000010304' + '05');
    const reader = new Reader(data, () => new Error('short'));
    expect([reader.u8(), reader.u16(), reader.u32()]).toEqual([0xfe, 0x1234, 0xdeadbeef]);
    expect(reader.short()).toEqual(bytes(1, 2));
    expect(reader.long()).toEqual(bytes(3));
    expect(reader.bytes(2)).toEqual(bytes(4, 5));
    expect(reader.atEnd).toBe(true);
  });

  it('writes the largest value of each field', () => {
    const data = new Writer()
      .u8(255)
      .u16(65535)
      .u32(2 ** 32 - 1)
      .toBytes();
    expect(toHex(data)).toBe('ffffffffffffff');
  });

  it.each([
    ['u8', (writer: Writer, value: number) => writer.u8(value), 256],
    ['u16', (writer: Writer, value: number) => writer.u16(value), 65536],
    ['u32', (writer: Writer, value: number) => writer.u32(value), 2 ** 32],
  ])('refuses a %s out of range', (_, write, limit) => {
    for (const value of [-1, limit, 1.5, Number.NaN, Infinity]) {
      expect(() => write(new Writer(), value)).toThrow(RangeError);
    }
  });

  it('refuses a short field over 255 bytes, writing nothing of it', () => {
    const writer = new Writer().u8(7);
    expect(() => writer.short(new Uint8Array(256))).toThrow(RangeError);
    expect(writer.short(new Uint8Array(255)).toBytes()).toHaveLength(1 + 1 + 255);
  });

  it('copies what it is given', () => {
    const source = bytes(1, 2);
    const writer = new Writer().bytes(source).short(source).long(source);
    source[0] = 9;
    expect(toHex(writer.toBytes())).toBe('0102' + '020102' + '000000020102');
  });

  it('refuses bytes that are not a Uint8Array', () => {
    for (const write of ['bytes', 'short', 'long'] as const) {
      expect(() => new Writer()[write]([1] as unknown as Uint8Array)).toThrow(TypeError);
    }
  });
});
