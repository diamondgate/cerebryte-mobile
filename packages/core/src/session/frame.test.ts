import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/session.json' with { type: 'json' };
import { concatBytes, fromHex, toHex, Writer } from '../bytes';
import { bytes } from '../../test/signed-object.fixtures';
import { vectorProvider } from '../../test/vector-provider';
import {
  type FrameHeader,
  encodeFrame,
  encodeFrameHeader,
  FrameRejection,
  frameRejectionReasons,
  MAX_FRAME_LENGTH,
  MAX_PAYLOAD,
  openFrame,
  parseFrame,
  sealFrame,
} from './frame';

const objects: Record<string, string> = vector.objects;
const SESSION = fromHex(vector.handshake.session_id);
const object = (name: string) => bytes(objects[name] ?? '');

function reason(data: Uint8Array): string {
  try {
    parseFrame(data);
    return 'parsed';
  } catch (error) {
    if (error instanceof FrameRejection) return error.reason;
    throw error;
  }
}

/** A frame written field by field: version, type, session id, counter, then the long fields. */
function rawFrame(type: number, longs: Uint8Array[], version = 1, counter = 0) {
  const writer = new Writer().u16(version).u8(type).bytes(SESSION).u32(counter);
  for (const field of longs) writer.long(field);
  return writer.toBytes();
}

const ENCAPSULATION = new Uint8Array(1120).fill(7);
const CIPHERTEXT = new Uint8Array(1024 + 16).fill(9);

describe('parseFrame with the session vectors', () => {
  it('reads the first request', () => {
    const data = object('request-1');
    const frame = parseFrame(data);
    expect(frame.header).toEqual({ type: 'request', sessionId: SESSION, counter: 1 });
    expect(frame.encodedHeader).toEqual(data.subarray(0, 23));
    expect(frame.encapsulation).toBeNull();
    expect(frame.ciphertext).toHaveLength(1024 + 16);
    expect(encodeFrame(frame)).toEqual(data);
  });

  it('reads the finish and its encapsulation', () => {
    const data = object('finish');
    const frame = parseFrame(data);
    expect(frame.header).toEqual({ type: 'finish', sessionId: SESSION, counter: 0 });
    expect(frame.encapsulation).toHaveLength(1120);
    expect(encodeFrame(frame)).toEqual(data);
  });

  it.each([
    ['request-1', 'request'],
    ['request-2', 'request'],
    ['response-1', 'response'],
    ['close-by-initiator', 'close'],
    ['close-by-responder', 'close'],
  ])('reads %s as a %s frame', (name, type) => {
    expect(parseFrame(object(name)).header.type).toBe(type);
  });

  it.each([
    'request-truncated',
    'request-version-2',
    'request-not-whole-buckets',
    'request-between-buckets',
    'finish-truncated',
  ])('refuses %s as malformed_frame', (name) => {
    expect(reason(object(name))).toBe('malformed_frame');
  });
});

describe('parseFrame', () => {
  it.each([
    ['version 0', rawFrame(2, [CIPHERTEXT], 0)],
    ['version 2', rawFrame(2, [CIPHERTEXT], 2)],
    ['type 0', rawFrame(0, [CIPHERTEXT])],
    ['type 5', rawFrame(5, [CIPHERTEXT])],
    ['a finish without an encapsulation', rawFrame(1, [CIPHERTEXT])],
    [
      'a finish with a 1119-byte encapsulation',
      rawFrame(1, [ENCAPSULATION.subarray(1), CIPHERTEXT]),
    ],
    ['a request with an encapsulation', rawFrame(2, [ENCAPSULATION, CIPHERTEXT])],
    ['a close with an encapsulation', rawFrame(4, [ENCAPSULATION, CIPHERTEXT])],
    ['an empty ciphertext', rawFrame(2, [new Uint8Array(0)])],
    ['a ciphertext of a tag alone', rawFrame(2, [new Uint8Array(16)])],
    ['a ciphertext a byte short of a bucket', rawFrame(2, [new Uint8Array(1024 + 15)])],
    ['a ciphertext a byte past a bucket', rawFrame(2, [new Uint8Array(1024 + 17)])],
    ['a plaintext over 4 MiB', rawFrame(2, [new Uint8Array((4 << 20) + 1024 + 16)])],
    ['a trailing byte', concatBytes(rawFrame(2, [CIPHERTEXT]), Uint8Array.of(0))],
    ['a header alone', rawFrame(2, [])],
    ['nothing', new Uint8Array(0)],
    ['a frame over the largest length', new Uint8Array(MAX_FRAME_LENGTH + 1)],
  ])('refuses %s as malformed_frame', (_, data) => {
    expect(reason(data)).toBe('malformed_frame');
  });

  it('takes the largest plaintext, in a finish of the largest length', () => {
    const data = rawFrame(1, [ENCAPSULATION, new Uint8Array((4 << 20) + 16)]);
    expect(data).toHaveLength(MAX_FRAME_LENGTH);
    expect(reason(data)).toBe('parsed');
  });

  it('has the bounds of session.md', () => {
    expect(MAX_FRAME_LENGTH).toBe(4_195_471);
    expect(MAX_PAYLOAD).toBe(4 * 1024 * 1024 - 4);
    expect(frameRejectionReasons).toEqual([
      'malformed_frame',
      'wrong_session',
      'unexpected_frame_type',
      'counter_out_of_order',
      'frame_unseal_failed',
      'invalid_padding',
      'invalid_message',
    ]);
    expect(frameRejectionReasons.map((r) => new FrameRejection(r).followsOpening)).toEqual([
      false,
      false,
      false,
      false,
      false,
      true,
      true,
    ]);
  });

  it('returns copies', () => {
    const data = object('request-1');
    const frame = parseFrame(data);
    data.fill(0);
    expect(frame.encodedHeader[0]).toBe(0);
    expect(frame.encodedHeader[1]).toBe(1);
    expect(frame.header.sessionId).toEqual(SESSION);
  });

  it('refuses input that is not a Uint8Array', () => {
    expect(() => parseFrame(Array.from(object('request-1')) as never)).toThrow(TypeError);
  });
});

describe('encodeFrame and encodeFrameHeader', () => {
  const header: FrameHeader = { type: 'request', sessionId: SESSION, counter: 0xffffffff };

  it('encode the header as the vectors do', () => {
    expect(toHex(encodeFrameHeader({ type: 'request', sessionId: SESSION, counter: 1 }))).toBe(
      toHex(object('request-1').subarray(0, 23)),
    );
    expect(toHex(encodeFrameHeader(header))).toBe(`000102${vector.handshake.session_id}ffffffff`);
  });

  it.each([
    ['a session id of 15 bytes', { header: { ...header, sessionId: SESSION.subarray(1) } }],
    ['a counter of 2^32', { header: { ...header, counter: 2 ** 32 } }],
    ['a negative counter', { header: { ...header, counter: -1 } }],
    ['an unknown type', { header: { ...header, type: 'hello' } }],
    ['a finish without an encapsulation', { header: { ...header, type: 'finish' } }],
    ['a request with an encapsulation', { encapsulation: ENCAPSULATION }],
    [
      'a finish with a short encapsulation',
      { header: { ...header, type: 'finish' }, encapsulation: ENCAPSULATION.subarray(1) },
    ],
    ['a ciphertext that is no whole number of buckets', { ciphertext: CIPHERTEXT.subarray(1) }],
  ])('refuse %s', (_, change) => {
    const frame = { header, encapsulation: null, ciphertext: CIPHERTEXT, ...change } as never;
    expect(() => encodeFrame(frame)).toThrow();
  });
});

describe('sealFrame and openFrame', () => {
  async function contexts() {
    const { privateKey, publicKey } = await vectorProvider.generateDecapsulationKey();
    const info = Uint8Array.of(1, 2, 3);
    const sender = await vectorProvider.setupSender(publicKey, info);
    const recipient = await vectorProvider.setupRecipient(privateKey, sender.encapsulation, info);
    return { sender, recipient };
  }
  const header: FrameHeader = { type: 'request', sessionId: SESSION, counter: 3 };
  const payload = Uint8Array.from('hello', (c) => c.charCodeAt(0));

  it('seal a payload that opens under the same header, with or without an encapsulation', async () => {
    const { sender, recipient } = await contexts();
    const data = await sealFrame(sender.context, header, payload);
    if (!data) throw new Error('not sealed');
    const frame = parseFrame(data);
    expect(frame.header).toEqual(header);
    expect(frame.ciphertext).toHaveLength(1024 + 16);
    expect(await openFrame(recipient, frame)).toEqual(payload);

    const finish = await sealFrame(
      sender.context,
      { ...header, type: 'finish' },
      payload,
      sender.encapsulation,
    );
    if (!finish) throw new Error('not sealed');
    expect(parseFrame(finish).encapsulation).toEqual(sender.encapsulation);
    expect(await openFrame(recipient, parseFrame(finish))).toEqual(payload);
  });

  it('open nothing under an altered header, and leave the context in step', async () => {
    const { sender, recipient } = await contexts();
    const data = await sealFrame(sender.context, header, payload);
    if (!data) throw new Error('not sealed');
    const altered = new Uint8Array(data);
    altered[22] = 4;
    await expect(openFrame(recipient, parseFrame(altered))).rejects.toThrow(
      new FrameRejection('frame_unseal_failed'),
    );
    expect(await openFrame(recipient, parseFrame(data))).toEqual(payload);
  });

  it('seal the largest payload, and refuse one byte more without sealing', async () => {
    const { sender, recipient } = await contexts();
    expect(await sealFrame(sender.context, header, new Uint8Array(MAX_PAYLOAD + 1))).toBeNull();
    const largest = await sealFrame(sender.context, header, new Uint8Array(MAX_PAYLOAD));
    if (!largest) throw new Error('not sealed');
    expect(largest).toHaveLength(MAX_FRAME_LENGTH - 4 - 1120);
    expect(await openFrame(recipient, parseFrame(largest))).toHaveLength(MAX_PAYLOAD);
  });
});
