// Byte helpers shared by the protocol parsers: lowercase hex, strict base64, an input copy,
// concatenation, constant-time equality, and a bounds-checked big-endian reader and writer.

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** Parses lowercase hex with no prefix, separators or whitespace; throws SyntaxError otherwise. */
export function fromHex(text: string): Uint8Array<ArrayBuffer> {
  if (text.length % 2 !== 0 || /[^0-9a-f]/.test(text)) throw new SyntaxError('not lowercase hex');
  return Uint8Array.from({ length: text.length / 2 }, (_, index) =>
    Number.parseInt(text.slice(2 * index, 2 * index + 2), 16),
  );
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64_VALUES: ReadonlyMap<string, number> = new Map(
  Array.from(BASE64_ALPHABET, (character, value) => [character, value]),
);

/** Base64 in the standard alphabet with padding (RFC 4648 section 4). */
export function toBase64(bytes: Uint8Array): string {
  let text = '';
  for (let offset = 0; offset < bytes.length; offset += 3) {
    const group = bytes.subarray(offset, offset + 3);
    const bits = ((group[0] ?? 0) << 16) | ((group[1] ?? 0) << 8) | (group[2] ?? 0);
    for (let index = 0; index < 4; index++) {
      text +=
        index <= group.length ? (BASE64_ALPHABET[(bits >> (18 - 6 * index)) & 0x3f] ?? '') : '=';
    }
  }
  return text;
}

/**
 * The bytes of `text` in its one canonical base64 spelling, or null for anything else: the
 * standard alphabet, padded to a multiple of 4 characters, no whitespace or other characters, and
 * the unused bits of the last character zero. Written out rather than left to atob or
 * Uint8Array.fromBase64, which accept other spellings and are not on every platform.
 */
export function fromBase64Strict(text: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof text !== 'string' || text.length % 4 !== 0) return null;
  const padding = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  const bytes = new Uint8Array((text.length / 4) * 3 - padding);
  for (let offset = 0; offset < text.length; offset += 4) {
    const last = offset + 4 === text.length;
    const used = last ? 4 - padding : 4;
    let bits = 0;
    for (let index = 0; index < 4; index++) {
      const value = index < used ? BASE64_VALUES.get(text.charAt(offset + index)) : 0;
      if (value === undefined) return null;
      bits = (bits << 6) | value;
    }
    // One padding character leaves 2 unused bits, two leave 4: they must be zero.
    if (last && (bits & (((1 << (2 * padding)) - 1) << (6 * padding))) !== 0) return null;
    const start = (offset / 4) * 3;
    for (let index = 0; index < 3 && start + index < bytes.length; index++) {
      bytes[start + index] = (bits >> (16 - 8 * index)) & 0xff;
    }
  }
  return bytes;
}

/**
 * A copy of `data`, which must be a Uint8Array (a Node Buffer is one); anything else is a TypeError.
 * `new Uint8Array` alone would wrap an ArrayBuffer instead of copying it.
 */
export function copyBytes(data: Uint8Array, name: string): Uint8Array<ArrayBuffer> {
  if (!(data instanceof Uint8Array)) throw new TypeError(`${name} is not a Uint8Array`);
  return new Uint8Array(data);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const joined = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
}

/**
 * Whether `a` and `b` hold the same bytes, in time that depends on their lengths but not their
 * contents. Lengths are not treated as secret.
 */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let index = 0; index < a.length; index++) difference |= (a[index] ?? 0) ^ (b[index] ?? 0);
  return difference === 0;
}

/**
 * Big-endian reads that throw the parser's own error when the input runs out. Every length is
 * checked against what remains before anything is copied, so an untrusted length never sizes an
 * allocation.
 */
export class Reader {
  readonly #bytes: Uint8Array;
  readonly #malformed: () => Error;
  #offset = 0;

  constructor(bytes: Uint8Array, malformed: () => Error) {
    this.#bytes = bytes;
    this.#malformed = malformed;
  }

  get atEnd(): boolean {
    return this.#offset === this.#bytes.length;
  }

  /** How many bytes have been read. */
  get offset(): number {
    return this.#offset;
  }

  /** A copy of the next `count` bytes. */
  bytes(count: number): Uint8Array<ArrayBuffer> {
    const remaining = this.#bytes.length - this.#offset;
    if (!Number.isInteger(count) || count < 0 || count > remaining) throw this.#malformed();
    const start = this.#offset;
    this.#offset += count;
    // Not slice(): Node's Buffer.prototype.slice returns a view.
    return new Uint8Array(this.#bytes.subarray(start, this.#offset));
  }

  u8(): number {
    return Number(this.#unsigned(1));
  }

  u16(): number {
    return Number(this.#unsigned(2));
  }

  u32(): number {
    return Number(this.#unsigned(4));
  }

  u64(): bigint {
    return this.#unsigned(8);
  }

  i64(): bigint {
    return BigInt.asIntN(64, this.#unsigned(8));
  }

  /** u8 length, then the bytes. */
  short(): Uint8Array<ArrayBuffer> {
    return this.bytes(this.u8());
  }

  /** u32 length, then the bytes. */
  long(): Uint8Array<ArrayBuffer> {
    return this.bytes(this.u32());
  }

  #unsigned(size: number): bigint {
    return this.bytes(size).reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);
  }
}

/**
 * Big-endian writes, the inverse of Reader. A value or length out of its field's range throws a
 * RangeError rather than wrap, and bytes are copied as they are written.
 */
export class Writer {
  readonly #parts: Uint8Array<ArrayBuffer>[] = [];

  bytes(data: Uint8Array): this {
    this.#parts.push(copyBytes(data, 'writer: bytes'));
    return this;
  }

  u8(value: number): this {
    return this.#unsigned(value, 1);
  }

  u16(value: number): this {
    return this.#unsigned(value, 2);
  }

  u32(value: number): this {
    return this.#unsigned(value, 4);
  }

  /** u8 length, then the bytes. */
  short(data: Uint8Array): this {
    const bytes = copyBytes(data, 'writer: bytes');
    this.u8(bytes.length).#parts.push(bytes);
    return this;
  }

  /** u32 length, then the bytes. */
  long(data: Uint8Array): this {
    const bytes = copyBytes(data, 'writer: bytes');
    this.u32(bytes.length).#parts.push(bytes);
    return this;
  }

  /** Everything written, in order, as one new array. */
  toBytes(): Uint8Array<ArrayBuffer> {
    return concatBytes(...this.#parts);
  }

  #unsigned(value: number, size: number): this {
    if (!Number.isInteger(value) || value < 0 || value >= 2 ** (8 * size)) {
      throw new RangeError(`writer: ${value} is not a u${8 * size}`);
    }
    const part = new Uint8Array(size);
    for (let index = 0; index < size; index++) {
      part[index] = Math.floor(value / 2 ** (8 * (size - 1 - index))) & 0xff;
    }
    this.#parts.push(part);
    return this;
  }
}
