// Byte helpers shared by the protocol parsers: lowercase hex, an input copy, concatenation,
// constant-time equality and a bounds-checked big-endian reader.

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

  /** u32 length, then the bytes. */
  long(): Uint8Array<ArrayBuffer> {
    return this.bytes(this.u32());
  }

  #unsigned(size: number): bigint {
    return this.bytes(size).reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);
  }
}
