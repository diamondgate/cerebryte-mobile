import { describe, expect, it } from 'vitest';
import { RequestNotSent } from './carrier';
import { MAX_FRAME_LENGTH } from './frame';
import {
  type CarrierFetch,
  type CarrierFetchInit,
  type CarrierFetchResponse,
  ACCEPT_LIMIT,
  CarrierError,
  createDirectHttpCarrier,
  JSON_ANSWER_LIMIT,
} from './http-carrier';

const ascii = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));

interface Answer {
  status: number;
  headers?: Record<string, string>;
  body?: Uint8Array | string;
}

function response(answer: Answer): CarrierFetchResponse {
  const headers = new Map(
    Object.entries(answer.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]),
  );
  const body =
    typeof answer.body === 'string' ? ascii(answer.body) : (answer.body ?? new Uint8Array(0));
  return {
    status: answer.status,
    headers: { get: (name) => headers.get(name.toLowerCase()) ?? null },
    arrayBuffer: async () => body.slice().buffer,
  };
}

/** A fetch answering `answer`, recording each call. */
function fakeFetch(answer: Answer | ((init: CarrierFetchInit) => Promise<CarrierFetchResponse>)) {
  const calls: { url: string; init: CarrierFetchInit }[] = [];
  const fetch: CarrierFetch = async (url, init) => {
    calls.push({ url, init });
    return typeof answer === 'function' ? answer(init) : response(answer);
  };
  return { fetch, calls };
}

const carrierOf = (
  fetch: CarrierFetch,
  extra: { classifyNotSent?: (e: unknown) => boolean } = {},
) =>
  createDirectHttpCarrier({
    baseUrl: 'https://coordinator.example.com/api/',
    fetch,
    timeoutMs: 1000,
    ...extra,
  });

const json = (body: string, status = 200, headers: Record<string, string> = {}): Answer => ({
  status,
  headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  body,
});
const problem = (status: number, reason: string, headers: Record<string, string> = {}) =>
  json(`{"reason":${JSON.stringify(reason)},"detail":"x"}`, status, headers);

describe('createDirectHttpCarrier, routes', () => {
  it('asks GET /sessions/responder for the hint, as JSON', async () => {
    const { fetch, calls } = fakeFetch(
      json('{"responder":"coordinator-1","suite":1,"later":[{"x":null}]}'),
    );
    expect(await carrierOf(fetch).responder()).toEqual({
      kind: 'answer',
      value: { id: 'coordinator-1' },
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe('https://coordinator.example.com/api/sessions/responder');
    expect(calls[0]?.init).toMatchObject({
      method: 'GET',
      headers: { accept: 'application/json' },
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
    });
    expect(calls[0]?.init.body).toBeUndefined();
  });

  it('posts the hello to /sessions as a signed object, and answers the accept exactly', async () => {
    const accept = Uint8Array.from({ length: 300 }, (_, i) => i % 256);
    const { fetch, calls } = fakeFetch({
      status: 200,
      headers: { 'Content-Type': 'application/vnd.cerebryte.signed-object' },
      body: accept,
    });
    const hello = Uint8Array.of(1, 2, 3);
    expect(await carrierOf(fetch).open(hello)).toEqual({ kind: 'answer', value: accept });
    expect(calls[0]?.url).toBe('https://coordinator.example.com/api/sessions');
    expect(calls[0]?.init).toMatchObject({
      method: 'POST',
      headers: { 'content-type': 'application/vnd.cerebryte.signed-object' },
      body: hello,
    });
  });

  it('posts a frame to /sessions/frames, answering its frame, or null for a 204', async () => {
    const frame = Uint8Array.of(9, 9);
    const { fetch, calls } = fakeFetch({
      status: 200,
      headers: { 'content-type': 'application/vnd.cerebryte.session-frame' },
      body: frame,
    });
    const http = createDirectHttpCarrier({
      baseUrl: 'http://192.0.2.10:8080',
      fetch,
      timeoutMs: 1000,
    });
    expect(await http.exchange(Uint8Array.of(1))).toEqual({ kind: 'answer', value: frame });
    expect(calls[0]?.url).toBe('http://192.0.2.10:8080/sessions/frames');
    expect(calls[0]?.init).toMatchObject({
      method: 'POST',
      headers: { 'content-type': 'application/vnd.cerebryte.session-frame' },
    });
    const none = fakeFetch({ status: 204 });
    expect(await carrierOf(none.fetch).exchange(Uint8Array.of(1))).toEqual({
      kind: 'answer',
      value: null,
    });
  });

  it('refuses a base URL that is not an http or https API root', () => {
    const { fetch } = fakeFetch({ status: 204 });
    for (const baseUrl of [
      'ftp://coordinator.example.com',
      'coordinator.example.com',
      'https://coordinator.example.com/api?x=1',
      'https://coordinator.example.com/#a',
      'https://user@coordinator.example.com',
      'https://',
    ]) {
      expect(() => createDirectHttpCarrier({ baseUrl, fetch, timeoutMs: 1000 })).toThrow(
        RangeError,
      );
    }
    for (const timeoutMs of [0, -1, 1.5, Number.NaN]) {
      expect(() =>
        createDirectHttpCarrier({ baseUrl: 'https://coordinator.example.com', fetch, timeoutMs }),
      ).toThrow(RangeError);
    }
  });
});

describe('createDirectHttpCarrier, refusals', () => {
  it('maps a Problem to its status and checked reason', async () => {
    const { fetch } = fakeFetch(problem(401, 'session_unknown'));
    expect(await carrierOf(fetch).exchange(Uint8Array.of(1))).toEqual({
      kind: 'refused',
      problem: { status: 401, reason: 'session_unknown' },
    });
  });

  it('takes Retry-After as whole seconds', async () => {
    const { fetch } = fakeFetch(problem(503, 'verification_busy', { 'Retry-After': '1' }));
    expect(await carrierOf(fetch).open(Uint8Array.of(1))).toEqual({
      kind: 'refused',
      problem: { status: 503, reason: 'verification_busy', retryAfterSeconds: 1 },
    });
  });

  it.each(['soon', '1.5', 'Wed, 21 Oct 2026 07:28:00 GMT', '', '99999999999999999'])(
    'throws on a Retry-After of %j',
    async (value) => {
      const { fetch } = fakeFetch(problem(503, 'session_capacity', { 'retry-after': value }));
      await expect(carrierOf(fetch).open(Uint8Array.of(1))).rejects.toThrow(CarrierError);
    },
  );

  it.each([
    ['upper case', 'Session_Unknown'],
    ['a line break', 'session_unknown\nforged'],
    ['an escape', '\u001b[31mred'],
    ['65 characters', `a${'b'.repeat(64)}`],
  ])('takes a reason with %s as unrecognized_reason', async (_, reason) => {
    const { fetch } = fakeFetch(problem(400, reason));
    expect(await carrierOf(fetch).responder()).toEqual({
      kind: 'refused',
      problem: { status: 400, reason: 'unrecognized_reason' },
    });
  });

  it.each([
    ['a status the operation does not define', { status: 201, headers: {}, body: '' }],
    ['a redirect', { status: 302, headers: { location: 'https://example.com/' } }],
    ['a 204 for the hint', { status: 204 }],
    [
      'a Problem not in JSON',
      { status: 503, headers: { 'content-type': 'text/html' }, body: '<p>' },
    ],
    ['a Problem with no reason', json('{"detail":"x"}', 500)],
    ['a Problem whose reason is not a string', json('{"reason":7}', 500)],
    ['a Problem that is not JSON', json('{"reason":', 500)],
    ['a hint without its suite', json('{"responder":"coordinator-1"}')],
    ['a hint with a fractional suite', json('{"responder":"coordinator-1","suite":1.0}')],
    // The API's JSON is held to I-JSON, as signed bodies are, a member the carrier ignores included.
    ['a hint with a fraction in a member it ignores', json('{"responder":"a","suite":1,"x":0.5}')],
    ['a hint whose responder repeats', json('{"responder":"a","responder":"b","suite":1}')],
    [
      'a hint of another media type',
      { status: 200, headers: { 'content-type': 'text/plain' }, body: '{}' },
    ],
  ])('throws on %s', async (_, answer) => {
    const { fetch } = fakeFetch(answer as Answer);
    await expect(carrierOf(fetch).responder()).rejects.toThrow(CarrierError);
  });

  it('throws on an accept or a frame of another media type', async () => {
    const wrong = fakeFetch(json('{}'));
    await expect(carrierOf(wrong.fetch).open(Uint8Array.of(1))).rejects.toThrow(CarrierError);
    await expect(carrierOf(wrong.fetch).exchange(Uint8Array.of(1))).rejects.toThrow(CarrierError);
  });
});

describe('createDirectHttpCarrier, limits', () => {
  const sized = (type: string, length: number, declared?: number): Answer => ({
    status: 200,
    headers: {
      'content-type': type,
      ...(declared === undefined ? {} : { 'content-length': String(declared) }),
    },
    body: new Uint8Array(length),
  });

  it('takes an accept of 64 KiB and refuses one byte more, declared or not', async () => {
    const type = 'application/vnd.cerebryte.signed-object';
    expect(
      (await carrierOf(fakeFetch(sized(type, ACCEPT_LIMIT)).fetch).open(Uint8Array.of(1))).kind,
    ).toBe('answer');
    for (const answer of [sized(type, ACCEPT_LIMIT + 1), sized(type, 10, ACCEPT_LIMIT + 1)]) {
      await expect(carrierOf(fakeFetch(answer).fetch).open(Uint8Array.of(1))).rejects.toThrow(
        'too large',
      );
    }
  });

  it('takes a frame of the largest length and refuses one byte more', async () => {
    const type = 'application/vnd.cerebryte.session-frame';
    const largest = await carrierOf(fakeFetch(sized(type, MAX_FRAME_LENGTH)).fetch).exchange(
      Uint8Array.of(1),
    );
    expect(largest.kind).toBe('answer');
    await expect(
      carrierOf(fakeFetch(sized(type, MAX_FRAME_LENGTH + 1)).fetch).exchange(Uint8Array.of(1)),
    ).rejects.toThrow('too large');
  });

  it('refuses a JSON answer over its limit', async () => {
    const padded = `{"reason":"session_capacity","detail":"${'x'.repeat(JSON_ANSWER_LIMIT)}"}`;
    await expect(
      carrierOf(fakeFetch(json(padded, 503)).fetch).open(Uint8Array.of(1)),
    ).rejects.toThrow('too large');
  });
});

describe('createDirectHttpCarrier, failures', () => {
  it('throws a fetch failure as sent, unless classifyNotSent says nothing left', async () => {
    const refused = new Error('ECONNREFUSED');
    const failing: CarrierFetch = async () => {
      throw refused;
    };
    const sent = await carrierOf(failing)
      .exchange(Uint8Array.of(1))
      .catch((e: unknown) => e);
    expect(sent).toBeInstanceOf(CarrierError);
    expect(sent).not.toBeInstanceOf(RequestNotSent);
    expect((sent as Error).cause).toBe(refused);
    const classified = await carrierOf(failing, { classifyNotSent: (e) => e === refused })
      .exchange(Uint8Array.of(1))
      .catch((e: unknown) => e);
    expect(classified).toBeInstanceOf(RequestNotSent);
    expect((classified as Error).cause).toBe(refused);
  });

  it('aborts a call past its timeout, and never as RequestNotSent', async () => {
    let signal: { aborted: boolean } | undefined;
    const hanging: CarrierFetch = (_, init) =>
      new Promise((_, reject) => {
        signal = init.signal as { aborted: boolean } & EventTargetLike;
        (init.signal as EventTargetLike).addEventListener('abort', () =>
          reject(new Error('aborted')),
        );
      });
    const http = createDirectHttpCarrier({
      baseUrl: 'https://coordinator.example.com',
      fetch: hanging,
      timeoutMs: 5,
      classifyNotSent: () => true,
    });
    const error = await http.exchange(Uint8Array.of(1)).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CarrierError);
    expect((error as Error).message).toContain('timed out');
    expect(signal?.aborted).toBe(true);
  });

  it('times out a body that does not finish arriving', async () => {
    const slow: CarrierFetch = async (_, init) => ({
      status: 200,
      headers: {
        get: (name) => (name === 'content-type' ? 'application/vnd.cerebryte.session-frame' : null),
      },
      arrayBuffer: () =>
        new Promise((_, reject) => {
          (init.signal as EventTargetLike).addEventListener('abort', () =>
            reject(new Error('aborted')),
          );
        }),
    });
    const http = createDirectHttpCarrier({
      baseUrl: 'https://coordinator.example.com',
      fetch: slow,
      timeoutMs: 5,
    });
    await expect(http.exchange(Uint8Array.of(1))).rejects.toThrow('timed out');
  });
});

interface EventTargetLike {
  addEventListener(type: 'abort', listener: () => void): void;
}
