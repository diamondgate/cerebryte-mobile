// The session frame of the engine's docs/spec/session.md, "Frames", matching its Frame: a strict
// parser, its inverse, and sealing and opening a padded plaintext with the frame's header as the
// associated data. HPKE goes through the platform's CryptoProvider.
import { copyBytes, Reader, Writer } from '../bytes';
import type { HpkeRecipientContext, HpkeSenderContext } from '../crypto/provider';
import { BUCKET, pad, unpad } from '../protocol/padding';

/**
 * Why a frame was refused, in the order the checks run; stable, and used as metric labels. A frame
 * refused for one of the first five did not open and changes nothing; one refused for the last two
 * opened, so only the peer can have sealed it, and ends its session.
 */
export const frameRejectionReasons = [
  'malformed_frame',
  'wrong_session',
  'unexpected_frame_type',
  'counter_out_of_order',
  'frame_unseal_failed',
  'invalid_padding',
  'invalid_message',
] as const;

export type FrameRejectionReason = (typeof frameRejectionReasons)[number];

export class FrameRejection extends Error {
  readonly reason: FrameRejectionReason;

  constructor(reason: FrameRejectionReason, options?: ErrorOptions) {
    super(`session frame: ${reason}`, options);
    this.name = 'FrameRejection';
    this.reason = reason;
  }

  /** Whether the frame had opened, so the refusal ends an open session. */
  get followsOpening(): boolean {
    return this.reason === 'invalid_padding' || this.reason === 'invalid_message';
  }
}

export type FrameType = 'finish' | 'request' | 'response' | 'close';

export interface FrameHeader {
  readonly type: FrameType;
  /** 16 bytes: the first 16 of the hello's content hash. Opaque, not a UUID. */
  readonly sessionId: Uint8Array;
  /** The frame's number in its direction, from 0: a u32. */
  readonly counter: number;
}

export interface Frame {
  readonly header: FrameHeader;
  /** The 23-byte header exactly as received: the ciphertext's associated data. */
  readonly encodedHeader: Uint8Array;
  /** On a finish frame alone: the 1120-byte HPKE encapsulation to Kr. */
  readonly encapsulation: Uint8Array | null;
  /** The padded plaintext sealed, and the 16-byte tag. */
  readonly ciphertext: Uint8Array;
}

export const FRAME_VERSION = 1;
export const SESSION_ID_LENGTH = 16;
export const FRAME_HEADER_LENGTH = 23;
export const ENCAPSULATION_LENGTH = 1120;
const TAG_LENGTH = 16;
/** The padded plaintext is at most 4 MiB. */
export const MAX_FRAME_PLAINTEXT = 4 << 20;
/** The largest payload a frame holds: the padded plaintext less its u32 length. */
export const MAX_PAYLOAD = MAX_FRAME_PLAINTEXT - 4;
/**
 * The most bytes any frame takes: a finish holding the largest plaintext, 4 195 471 bytes. A
 * transport can refuse a longer frame before reading all of it.
 */
export const MAX_FRAME_LENGTH =
  FRAME_HEADER_LENGTH + 4 + ENCAPSULATION_LENGTH + 4 + MAX_FRAME_PLAINTEXT + TAG_LENGTH;

const TYPES: Readonly<Record<number, FrameType>> = {
  1: 'finish',
  2: 'request',
  3: 'response',
  4: 'close',
};

const malformed = () => new FrameRejection('malformed_frame');

/**
 * Parses strictly: version 1 and a known type; an encapsulation of 1120 bytes on a finish frame
 * and on no other; a ciphertext of 1 to 4096 whole buckets and the tag; nothing after it. Anything
 * else, a frame longer than MAX_FRAME_LENGTH included, is FrameRejection malformed_frame. Every
 * field is an independent copy. Anything but a Uint8Array is a TypeError.
 */
export function parseFrame(data: Uint8Array): Frame {
  if (!(data instanceof Uint8Array)) throw new TypeError('session frame is not a Uint8Array');
  if (data.length > MAX_FRAME_LENGTH) throw malformed();
  const bytes = copyBytes(data, 'session frame');
  const reader = new Reader(bytes, malformed);
  if (reader.u16() !== FRAME_VERSION) throw malformed();
  const type = TYPES[reader.u8()];
  if (!type) throw malformed();
  const sessionId = reader.bytes(SESSION_ID_LENGTH);
  const counter = reader.u32();
  const encodedHeader = bytes.slice(0, reader.offset);
  let encapsulation: Uint8Array | null = null;
  if (type === 'finish') {
    encapsulation = reader.long();
    if (encapsulation.length !== ENCAPSULATION_LENGTH) throw malformed();
  }
  const ciphertext = reader.long();
  if (!reader.atEnd || !isCiphertextLength(ciphertext.length)) throw malformed();
  return { header: { type, sessionId, counter }, encodedHeader, encapsulation, ciphertext };
}

/** `u16 version || u8 type || session id || u32 counter`. Throws for a header parseFrame refuses. */
export function encodeFrameHeader(header: FrameHeader): Uint8Array<ArrayBuffer> {
  const sessionId = copyBytes(header.sessionId, 'frame header: session id');
  if (sessionId.length !== SESSION_ID_LENGTH) {
    throw new RangeError('frame header: session id is not 16 bytes');
  }
  return new Writer()
    .u16(FRAME_VERSION)
    .u8(typeByte(header.type))
    .bytes(sessionId)
    .u32(header.counter)
    .toBytes();
}

/**
 * The wire bytes of a frame: the inverse of the parser. Throws TypeError or RangeError, encoding
 * nothing, for a frame the parser would refuse.
 */
export function encodeFrame(frame: Omit<Frame, 'encodedHeader'>): Uint8Array<ArrayBuffer> {
  const writer = new Writer().bytes(encodeFrameHeader(frame.header));
  const { encapsulation, ciphertext } = frame;
  if ((frame.header.type === 'finish') !== (encapsulation !== null)) {
    throw new RangeError('session frame: an encapsulation goes on a finish frame alone');
  }
  if (encapsulation !== null) {
    if (copyBytes(encapsulation, 'session frame: encapsulation').length !== ENCAPSULATION_LENGTH) {
      throw new RangeError('session frame: encapsulation is not 1120 bytes');
    }
    writer.long(encapsulation);
  }
  if (!isCiphertextLength(copyBytes(ciphertext, 'session frame: ciphertext').length)) {
    throw new RangeError('session frame: ciphertext is not whole buckets and a tag');
  }
  return writer.long(ciphertext).toBytes();
}

/**
 * The frame sealing `payload` in `context` under `header`, whose encoding is the associated data,
 * or null when the payload is longer than MAX_PAYLOAD; nothing is sealed then. A finish carries
 * `encapsulation`. Rejects as the context does.
 */
export async function sealFrame(
  context: HpkeSenderContext,
  header: FrameHeader,
  payload: Uint8Array,
  encapsulation: Uint8Array | null = null,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const encodedHeader = encodeFrameHeader(header);
  const plaintext = pad(payload, MAX_FRAME_PLAINTEXT);
  if (!plaintext) return null;
  try {
    const ciphertext = await context.seal(encodedHeader, plaintext);
    return encodeFrame({ header, encapsulation, ciphertext });
  } finally {
    plaintext.fill(0);
  }
}

/**
 * The payload of `frame`, opened in `context` with its header as received: FrameRejection
 * frame_unseal_failed when the ciphertext does not open, which leaves the context as it was, and
 * invalid_padding when it opens and its padding is wrong.
 */
export async function openFrame(
  context: HpkeRecipientContext,
  frame: Frame,
): Promise<Uint8Array<ArrayBuffer>> {
  const plaintext = await context.open(frame.encodedHeader, frame.ciphertext);
  if (!plaintext) throw new FrameRejection('frame_unseal_failed');
  const payload = unpad(plaintext);
  plaintext.fill(0);
  if (!payload) throw new FrameRejection('invalid_padding');
  return payload;
}

/** A padded plaintext of 1 to 4096 buckets, and the tag. */
function isCiphertextLength(length: number): boolean {
  const plaintext = length - TAG_LENGTH;
  return plaintext >= BUCKET && plaintext % BUCKET === 0 && plaintext <= MAX_FRAME_PLAINTEXT;
}

/** A switch, not an object lookup, so a name such as toString or __proto__ is no type. */
function typeByte(type: FrameType): number {
  switch (type) {
    case 'finish':
      return 1;
    case 'request':
      return 2;
    case 'response':
      return 3;
    case 'close':
      return 4;
    default:
      throw new TypeError('frame header: unknown type');
  }
}
