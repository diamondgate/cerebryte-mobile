// The padding of sealed-box plaintexts and session frames (docs/spec/sealed-box.md, "Padding"):
// u32 length || payload || zero bytes, up to the next multiple of 1024 bytes, so a box or frame
// shows a size bucket rather than its payload's exact length.
/** Plaintexts are padded to a whole number of buckets, at least one. */
export const BUCKET = 1024;
const LENGTH_PREFIX = 4;

/** The padded length for a payload of `length` bytes: the shortest whole number of buckets. */
export function paddedLength(length: number): number {
  return Math.max(1, Math.ceil((length + LENGTH_PREFIX) / BUCKET)) * BUCKET;
}

/**
 * `u32 length || payload || zeros`, or null when that would be longer than `maxPadded`: nothing is
 * allocated for a payload too large. Throws TypeError for a payload that is not a Uint8Array.
 */
export function pad(payload: Uint8Array, maxPadded: number): Uint8Array<ArrayBuffer> | null {
  if (!(payload instanceof Uint8Array)) throw new TypeError('pad: payload is not a Uint8Array');
  const length = paddedLength(payload.length);
  if (length > maxPadded) return null;
  const plaintext = new Uint8Array(length);
  new DataView(plaintext.buffer).setUint32(0, payload.length);
  plaintext.set(payload, LENGTH_PREFIX);
  return plaintext;
}

/**
 * The payload of a padded plaintext, as a copy, or null unless its length fits, its padding is the
 * shortest that reaches a whole number of buckets, and every padding byte is zero. Throws
 * TypeError for a plaintext that is not a Uint8Array.
 */
export function unpad(plaintext: Uint8Array): Uint8Array<ArrayBuffer> | null {
  if (!(plaintext instanceof Uint8Array)) {
    throw new TypeError('unpad: plaintext is not a Uint8Array');
  }
  if (plaintext.length < LENGTH_PREFIX) return null;
  const length = new DataView(plaintext.buffer, plaintext.byteOffset, LENGTH_PREFIX).getUint32(0);
  if (length > plaintext.length - LENGTH_PREFIX || paddedLength(length) !== plaintext.length) {
    return null;
  }
  const end = LENGTH_PREFIX + length;
  if (!plaintext.subarray(end).every((byte) => byte === 0)) return null;
  // Not slice(): Node's Buffer.prototype.slice returns a view.
  return new Uint8Array(plaintext.subarray(LENGTH_PREFIX, end));
}
