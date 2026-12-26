import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/session.json' with { type: 'json' };
import { concatBytes, fromHex, toHex, Writer } from '../bytes';
import { bytes } from '../../test/signed-object.fixtures';
import {
  type SessionRequest,
  type SessionResponse,
  decodeSessionRequest,
  decodeSessionResponse,
  encodeSessionRequest,
  encodeSessionResponse,
} from './message';

interface VectorRequest {
  method: string;
  path: string;
  content_type?: string;
  body: string;
}
interface VectorResponse {
  status: number;
  content_type?: string;
  body: string;
}

// Every message the vectors' request and response steps expect opened, with its fields. The JSON's
// inferred union of step shapes does not narrow, so the steps are read as this one shape.
interface Step {
  message?: string;
  request?: VectorRequest;
  response?: VectorResponse;
}
const steps = vector.cases.flatMap((c) => c.steps) as unknown as Step[];
const requests = new Map<string, VectorRequest>();
const responses = new Map<string, VectorResponse>();
for (const { message, request, response } of steps) {
  if (message !== undefined && request) requests.set(message, request);
  if (message !== undefined && response) responses.set(message, response);
}

const text = (value: string) => Uint8Array.from(value, (c) => c.charCodeAt(0));
const REQUEST: SessionRequest = {
  method: 'GET',
  path: '/jobs',
  contentType: null,
  body: new Uint8Array(0),
};
const RESPONSE: SessionResponse = {
  status: 200,
  contentType: 'application/json',
  body: text('{}'),
};

describe('session messages with the session vectors', () => {
  it('has the two requests and two responses the request and response cases open', () => {
    expect(requests.size).toBe(2);
    expect(responses.size).toBe(2);
  });

  it.each([...requests])('decodes and re-encodes the request %s', (hex, fields) => {
    const request: SessionRequest = {
      method: fields.method,
      path: fields.path,
      contentType: fields.content_type ?? null,
      body: bytes(fields.body),
    };
    expect(decodeSessionRequest(fromHex(hex))).toEqual(request);
    expect(toHex(encodeSessionRequest(request) ?? new Uint8Array(0))).toBe(hex);
  });

  it.each([...responses])('decodes and re-encodes the response %s', (hex, fields) => {
    const response: SessionResponse = {
      status: fields.status,
      contentType: fields.content_type ?? null,
      body: bytes(fields.body),
    };
    expect(decodeSessionResponse(fromHex(hex))).toEqual(response);
    expect(toHex(encodeSessionResponse(response) ?? new Uint8Array(0))).toBe(hex);
  });
});

describe('encodeSessionRequest and decodeSessionRequest', () => {
  it.each([
    ['a method of 16 letters', { method: 'A'.repeat(16) }],
    ['a path with a query', { path: '/a?b=c&d=~' }],
    ['the path "/"', { path: '/' }],
    ['a content type with a space', { contentType: 'text/plain; charset=utf-8', body: text('x') }],
    ['a content type of 255 bytes', { contentType: 'a'.repeat(255), body: text('x') }],
    ['a content type and an empty body', { contentType: 'text/plain' }],
  ])('round-trips %s', (_, change) => {
    const request = { ...REQUEST, ...change };
    const encoded = encodeSessionRequest(request);
    expect(encoded).not.toBeNull();
    expect(decodeSessionRequest(encoded ?? new Uint8Array(0))).toEqual(request);
  });

  it.each([
    ['an empty method', { method: '' }],
    ['a method of 17 letters', { method: 'A'.repeat(17) }],
    ['a lowercase method', { method: 'get' }],
    ['a method with a digit', { method: 'GET2' }],
    ['an empty path', { path: '' }],
    ['a path without its slash', { path: 'jobs' }],
    ['a path with a space', { path: '/a b' }],
    ['a path with DEL', { path: '/a\u007f' }],
    ['a path outside ASCII', { path: '/caf\u00e9' }],
    ['a body without a content type', { body: text('x') }],
    ['an empty content type', { contentType: '' }],
    ['a content type with a tab', { contentType: 'a\tb' }],
    ['a content type of 256 bytes', { contentType: 'a'.repeat(256) }],
    ['a content type outside ASCII', { contentType: 'text/\u0100' }],
  ])('refuses to encode %s', (_, change) => {
    expect(encodeSessionRequest({ ...REQUEST, ...change })).toBeNull();
  });

  const field = (method: string, path: string, contentType: string, body: Uint8Array) =>
    new Writer().short(text(method)).long(text(path)).short(text(contentType)).long(body).toBytes();

  it.each([
    ['an empty method', field('', '/', '', new Uint8Array(0))],
    ['a lowercase method', field('get', '/', '', new Uint8Array(0))],
    ['a path without its slash', field('GET', 'a', '', new Uint8Array(0))],
    ['a body without a content type', field('GET', '/', '', text('x'))],
    ['a content type with a control byte', field('GET', '/', 'a\u0001', text('x'))],
    ['a trailing byte', concatBytes(field('GET', '/', '', new Uint8Array(0)), Uint8Array.of(0))],
    ['a truncated body', field('GET', '/', 'a', text('xy')).subarray(0, -1)],
    ['nothing', new Uint8Array(0)],
    ['the byte 0xFF', Uint8Array.of(0xff)],
  ])('refuses to decode %s', (_, data) => {
    expect(decodeSessionRequest(data)).toBeNull();
  });

  it('refuses fields of the wrong type', () => {
    for (const change of [
      { method: 1 },
      { path: null },
      { body: [1] },
      { contentType: undefined },
    ]) {
      expect(() => encodeSessionRequest({ ...REQUEST, ...change } as never)).toThrow(TypeError);
    }
  });
});

describe('encodeSessionResponse and decodeSessionResponse', () => {
  it.each([100, 204, 599])('round-trips status %d', (status) => {
    const response = { ...RESPONSE, status };
    expect(decodeSessionResponse(encodeSessionResponse(response) ?? new Uint8Array(0))).toEqual(
      response,
    );
  });

  it('round-trips a response with no content type and no body', () => {
    const response = { status: 202, contentType: null, body: new Uint8Array(0) };
    expect(toHex(encodeSessionResponse(response) ?? new Uint8Array(0))).toBe('00ca0000000000');
  });

  it.each([
    ['status 99', { status: 99 }],
    ['status 600', { status: 600 }],
    ['a fractional status', { status: 200.5 }],
    ['a body without a content type', { contentType: null }],
    ['an empty content type', { contentType: '' }],
  ])('refuses to encode %s', (_, change) => {
    expect(encodeSessionResponse({ ...RESPONSE, ...change })).toBeNull();
  });

  const field = (status: number, contentType: string, body: Uint8Array) =>
    new Writer().u16(status).short(text(contentType)).long(body).toBytes();

  it.each([
    ['status 99', field(99, '', new Uint8Array(0))],
    ['status 600', field(600, '', new Uint8Array(0))],
    ['status 65535', field(65535, '', new Uint8Array(0))],
    ['a body without a content type', field(200, '', text('x'))],
    ['a trailing byte', concatBytes(field(200, '', new Uint8Array(0)), Uint8Array.of(0))],
    ['a truncated status', Uint8Array.of(0)],
  ])('refuses to decode %s', (_, data) => {
    expect(decodeSessionResponse(data)).toBeNull();
  });

  it('refuses a status that is not a number', () => {
    expect(() => encodeSessionResponse({ ...RESPONSE, status: '200' } as never)).toThrow(TypeError);
  });

  it('decodes a path of megabytes', () => {
    const path = `/${'a'.repeat(1 << 20)}`;
    const encoded = encodeSessionRequest({ ...REQUEST, path });
    expect(decodeSessionRequest(encoded ?? new Uint8Array(0))?.path).toBe(path);
  });
});
