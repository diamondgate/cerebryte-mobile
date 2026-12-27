import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/session.json' with { type: 'json' };
import { fromHex, toBase64, toHex } from '../bytes';
import { contentHash, parseSignedObject } from '../protocol/signed-object';
import { bytes } from '../../test/signed-object.fixtures';
import { vectorProvider } from '../../test/vector-provider';
import { parseFrame } from './frame';
import {
  ACCEPT_BODY,
  decodeHandshakeBody,
  encodeFinishBody,
  encodeHelloBody,
  FINISH_BODY,
  HELLO_BODY,
  i2rInfo,
  r2iInfo,
  SessionRejection,
  sessionIdOf,
  sessionRejectionReasons,
  transcriptHash,
} from './handshake';

const { handshake } = vector;
const objects: Record<string, string> = vector.objects;
const object = (name: string) => bytes(objects[name] ?? '');
const raw = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));

function reason(run: () => unknown): string {
  try {
    run();
    return 'ok';
  } catch (error) {
    if (error instanceof SessionRejection) return error.reason;
    throw error;
  }
}

describe('the handshake of the vectors', () => {
  it('has the hashes, session id, info strings and transcript hash the vectors give', async () => {
    const hello = parseSignedObject(object(handshake.hello));
    const accept = parseSignedObject(object(handshake.accept));
    const helloHash = await contentHash(vectorProvider, hello);
    const acceptHash = await contentHash(vectorProvider, accept);
    expect(toHex(helloHash)).toBe(handshake.hello_hash);
    expect(toHex(acceptHash)).toBe(handshake.accept_hash);
    expect(toHex(sessionIdOf(helloHash))).toBe(handshake.session_id);

    const acceptBody = decodeHandshakeBody(accept.body, ACCEPT_BODY);
    expect(toHex(acceptBody.hello_hash)).toBe(handshake.hello_hash);
    expect(toHex(await r2iInfo(vectorProvider, helloHash, acceptBody.public_key))).toBe(
      handshake.r2i_info,
    );
    expect(toHex(i2rInfo(helloHash, acceptHash))).toBe(handshake.i2r_info);

    const { encapsulation } = parseFrame(object(handshake.finish));
    if (!encapsulation) throw new Error('the finish frame has no encapsulation');
    expect(toHex(await transcriptHash(vectorProvider, helloHash, acceptHash, encapsulation))).toBe(
      handshake.transcript_hash,
    );
  });

  it("decodes the hello's body to the responder and Ki", async () => {
    const hello = parseSignedObject(object(handshake.hello));
    const { publicKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.ki_seed));
    expect(decodeHandshakeBody(hello.body, HELLO_BODY)).toEqual({
      responder: vector.responder,
      public_key: publicKey,
    });
  });
});

describe('handshake bodies', () => {
  const key = new Uint8Array(1216).fill(7);
  const hash = new Uint8Array(32).fill(9);

  it('encode the hello and the finish so they decode back', () => {
    expect(decodeHandshakeBody(encodeHelloBody('mac-2', key), HELLO_BODY)).toEqual({
      responder: 'mac-2',
      public_key: key,
    });
    expect(decodeHandshakeBody(encodeFinishBody(hash), FINISH_BODY)).toEqual({
      transcript_hash: hash,
    });
  });

  it('keep exactly their members in the hello and the finish', () => {
    const hello = `{"responder":"mac-2","public_key":"${toBase64(key)}","resume":true}`;
    expect(reason(() => decodeHandshakeBody(raw(hello), HELLO_BODY))).toBe('unknown_field');
    const finish = `{"transcript_hash":"${toBase64(hash)}","extra":1}`;
    expect(reason(() => decodeHandshakeBody(raw(finish), FINISH_BODY))).toBe('unknown_field');
  });

  it('ignore any other member of the accept, but take an escaped known one as known', () => {
    const members = `"hello_hash":"${toBase64(hash)}","public_key":"${toBase64(key)}"`;
    const encapsulation = toBase64(new Uint8Array(1120));
    const ignored = `{${members},"encapsulation":"${encapsulation}","advice":{"x":[1]}}`;
    expect(decodeHandshakeBody(raw(ignored), ACCEPT_BODY).hello_hash).toEqual(hash);
    const escaped = `{${members},"encaps\\u0075lation":"${encapsulation}"}`;
    expect(decodeHandshakeBody(raw(escaped), ACCEPT_BODY).encapsulation).toHaveLength(1120);
    // Escaped, it is still that member, so given twice it is a duplicate.
    const twice = `{${members},"encapsulation":"${encapsulation}","encaps\\u0075lation":"AA=="}`;
    expect(reason(() => decodeHandshakeBody(raw(twice), ACCEPT_BODY))).toBe(
      'duplicate_member_name',
    );
  });

  it('refuse a known accept member that is null or a number as malformed_body', () => {
    const members = `"hello_hash":"${toBase64(hash)}","public_key":"${toBase64(key)}"`;
    for (const value of ['null', '1120']) {
      const body = `{${members},"encapsulation":${value}}`;
      expect(reason(() => decodeHandshakeBody(raw(body), ACCEPT_BODY))).toBe('malformed_body');
    }
  });

  it('refuse base64 that is not canonical in an accept member as malformed_body', () => {
    const encapsulation = toBase64(new Uint8Array(1120));
    // "QR==" has nonzero bits past its byte, which a lenient decoder would drop: it is "QQ==".
    for (const spelling of ['QR==', 'QQ', 'QQ=', 'QQ===', 'Q Q==', 'QQ==\n', 'Q-==', 'Q_==']) {
      const members = [
        `"hello_hash":"${spelling}","public_key":"${toBase64(key)}","encapsulation":"${encapsulation}"`,
        `"hello_hash":"${toBase64(hash)}","public_key":"${spelling}","encapsulation":"${encapsulation}"`,
        `"hello_hash":"${toBase64(hash)}","public_key":"${toBase64(key)}","encapsulation":"${spelling}"`,
      ];
      for (const body of members) {
        expect(reason(() => decodeHandshakeBody(raw(`{${body}}`), ACCEPT_BODY))).toBe(
          'malformed_body',
        );
      }
    }
    const canonical = `{"hello_hash":"QQ==","public_key":"${toBase64(key)}","encapsulation":"${encapsulation}"}`;
    expect(decodeHandshakeBody(raw(canonical), ACCEPT_BODY).hello_hash).toEqual(
      Uint8Array.of(0x41),
    );
  });

  it('refuse a responder that is no token rather than encode it', () => {
    expect(() => encodeHelloBody('mac\n2', key)).toThrow(RangeError);
    expect(() => encodeHelloBody('mäc', key)).toThrow(RangeError);
    expect(() => encodeHelloBody('', key)).toThrow(RangeError);
  });
});

describe('transcript', () => {
  it('binds the encapsulation, so another gives another hash', async () => {
    const hello = new Uint8Array(32).fill(1);
    const accept = new Uint8Array(32).fill(2);
    const first = await transcriptHash(vectorProvider, hello, accept, new Uint8Array(1120));
    const second = await transcriptHash(
      vectorProvider,
      hello,
      accept,
      new Uint8Array(1120).fill(1),
    );
    expect(toHex(first)).not.toBe(toHex(second));
  });

  it('takes the session id from a whole hash only', () => {
    expect(() => sessionIdOf(new Uint8Array(16))).toThrow(RangeError);
    expect(toHex(sessionIdOf(fromHex(handshake.hello_hash)))).toBe(handshake.session_id);
  });
});

describe('sessionRejectionReasons', () => {
  it('names each reason once, in the engine order', () => {
    expect(new Set(sessionRejectionReasons).size).toBe(sessionRejectionReasons.length);
    expect(sessionRejectionReasons.slice(-4)).toEqual([
      'pending_ended',
      'key_generation_failed',
      'signing_failed',
      'sealing_failed',
    ]);
    expect(sessionRejectionReasons.indexOf('signers_not_authorized')).toBeLessThan(
      sessionRejectionReasons.indexOf('malformed_body'),
    );
  });
});
