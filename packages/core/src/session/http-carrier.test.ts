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

  it.each([
    ['0', 0],
    [' 7 ', 7],
    ['99999999999999999999', Number.MAX_SAFE_INTEGER],
  ])('takes a Retry-After of %j as %s', async (value, seconds) => {
    const { fetch } = fakeFetch(problem(503, 'session_capacity', { 'retry-after': value }));
    expect(await carrierOf(fetch).open(Uint8Array.of(1))).toEqual({
      kind: 'refused',
      problem: { status: 503, reason: 'session_capacity', retryAfterSeconds: seconds },
    });
  });

  it.each(['-5', '+5', '-0', 'soon', '1.5', '1e3', 'Wed, 21 Oct 2026 07:28:00 GMT', ''])(
    'takes a Retry-After of %j as absent',
    async (value) => {
      const { fetch } = fakeFetch(problem(503, 'session_capacity', { 'retry-after': value }));
      expect(await carrierOf(fetch).open(Uint8Array.of(1))).toEqual({
        kind: 'refused',
        problem: { status: 503, reason: 'session_capacity' },
      });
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
    ['a hint with a fractional suite', json('{"responder":"coordinator-1","suite":1.5}')],
    ['a hint whose suite is a string', json('{"responder":"coordinator-1","suite":"1"}')],
    [
      'a hint whose suite is past 2^53',
      json('{"responder":"coordinator-1","suite":9007199254740992}'),
    ],
    ['a hint whose responder is not a string', json('{"responder":7,"suite":1}')],
    ['a hint that is a JSON array', json('[{"responder":"coordinator-1","suite":1}]')],
    [
      'a hint that is not UTF-8',
      {
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: Uint8Array.of(0x7b, 0xff, 0x7d),
      },
    ],
    ['a Problem whose reason is null', json('{"reason":null}', 503)],
    ['a Problem that is a JSON string', json('"session_unknown"', 401)],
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

describe('createDirectHttpCarrier, unsigned JSON read leniently', () => {
  it.each([
    ['a fractional member', '{"reason":"session_capacity","load":0.75}'],
    ['a member given twice', '{"reason":"session_capacity","detail":"a","detail":"b"}'],
    ['a member with an exponent', '{"reason":"session_capacity","limits":[1e3,{"x":-2.5E-1}]}'],
    ['a non-ASCII member name', '{"reason":"session_capacity","d\\u00e9tail":"x"}'],
    ['an inherited name', '{"__proto__":{"reason":"forged"},"reason":"session_capacity"}'],
  ])('takes the reason of a Problem with %s', async (_, body) => {
    const { fetch } = fakeFetch(json(body, 503, { 'Retry-After': '5' }));
    expect(await carrierOf(fetch).open(Uint8Array.of(1))).toEqual({
      kind: 'refused',
      problem: { status: 503, reason: 'session_capacity', retryAfterSeconds: 5 },
    });
  });

  it('takes a Problem whose reason is given twice at the last, still checked', async () => {
    const twice = fakeFetch(json('{"reason":"session_unknown","reason":"Forged\\nline"}', 401));
    expect(await carrierOf(twice.fetch).exchange(Uint8Array.of(1))).toEqual({
      kind: 'refused',
      problem: { status: 401, reason: 'unrecognized_reason' },
    });
  });

  it('takes a hint with members it does not use', async () => {
    const { fetch } = fakeFetch(
      json(
        '{"responder":"coordinator-1","suite":1,"later":0.5,"nested":{"a":[1e2]},"suite_name":"x"}',
      ),
    );
    expect(await carrierOf(fetch).responder()).toEqual({
      kind: 'answer',
      value: { id: 'coordinator-1' },
    });
  });

  it('takes a hint whose suite is written 1.0, which is the integer 1', async () => {
    const { fetch } = fakeFetch(json('{"responder":"coordinator-1","suite":1.0}'));
    expect((await carrierOf(fetch).responder()).kind).toBe('answer');
  });
});

/** A body stream of `chunks`, recording how much was read and whether it was cancelled. */
function streamed(chunks: unknown[]) {
  const state = { reads: 0, cancelled: false, arrayBuffer: false };
  const reader = {
    read: async () => {
      state.reads++;
      const value = chunks.shift();
      return value === undefined ? { done: true } : { done: false, value };
    },
    cancel: async () => {
      state.cancelled = true;
    },
  };
  const answer = (type: string): CarrierFetchResponse => ({
    status: 200,
    headers: { get: (name) => (name === 'content-type' ? type : null) },
    body: { getReader: () => reader },
    arrayBuffer: async () => {
      state.arrayBuffer = true;
      return new ArrayBuffer(0);
    },
  });
  return { state, answer };
}

describe('createDirectHttpCarrier, body streams', () => {
  const FRAME = 'application/vnd.cerebryte.session-frame';

  it('reads a body through its stream, never arrayBuffer', async () => {
    const { state, answer } = streamed([Uint8Array.of(1, 2), Uint8Array.of(3)]);
    const http = carrierOf(async () => answer(FRAME));
    expect(await http.exchange(Uint8Array.of(1))).toEqual({
      kind: 'answer',
      value: Uint8Array.of(1, 2, 3),
    });
    expect(state.arrayBuffer).toBe(false);
  });

  it('stops at the limit and cancels the stream, reading no further', async () => {
    const half = new Uint8Array(ACCEPT_LIMIT / 2);
    const chunks = [half, half, Uint8Array.of(0), half, half];
    const { state, answer } = streamed(chunks);
    const http = carrierOf(async () => answer('application/vnd.cerebryte.signed-object'));
    await expect(http.open(Uint8Array.of(1))).rejects.toThrow('too large');
    expect(state.cancelled).toBe(true);
    expect(state.reads).toBe(3);
  });

  it('takes a streamed body of exactly the limit', async () => {
    const { answer } = streamed([new Uint8Array(ACCEPT_LIMIT)]);
    const http = carrierOf(async () => answer('application/vnd.cerebryte.signed-object'));
    expect((await http.open(Uint8Array.of(1))).kind).toBe('answer');
  });

  it('refuses a stream that yields anything but bytes', async () => {
    const { state, answer } = streamed(['text']);
    await expect(carrierOf(async () => answer(FRAME)).exchange(Uint8Array.of(1))).rejects.toThrow(
      'not bytes',
    );
    expect(state.cancelled).toBe(true);
  });

  it('falls back to arrayBuffer where there is no stream', async () => {
    let read = false;
    const http = carrierOf(async () => ({
      status: 200,
      headers: { get: (name) => (name === 'content-type' ? FRAME : null) },
      body: null,
      arrayBuffer: async () => {
        read = true;
        return Uint8Array.of(7).buffer;
      },
    }));
    expect(await http.exchange(Uint8Array.of(1))).toEqual({
      kind: 'answer',
      value: Uint8Array.of(7),
    });
    expect(read).toBe(true);
  });
});

describe('createDirectHttpCarrier, a fetch that ignores its signal', () => {
  const never = <T>() => new Promise<T>(() => undefined);

  it('rejects as timed out when fetch never settles', async () => {
    const http = createDirectHttpCarrier({
      baseUrl: 'https://coordinator.example.com',
      fetch: () => never(),
      timeoutMs: 5,
      classifyNotSent: () => true,
    });
    const error = await http.exchange(Uint8Array.of(1)).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CarrierError);
    expect(error).not.toBeInstanceOf(RequestNotSent);
    expect((error as Error).message).toContain('timed out');
  });

  it('rejects as timed out when the body never finishes, streamed or not', async () => {
    const FRAME = 'application/vnd.cerebryte.session-frame';
    const headers = { get: (name: string) => (name === 'content-type' ? FRAME : null) };
    const answers: CarrierFetchResponse[] = [
      { status: 200, headers, arrayBuffer: () => never() },
      {
        status: 200,
        headers,
        body: { getReader: () => ({ read: () => never(), cancel: async () => undefined }) },
        arrayBuffer: () => never(),
      },
    ];
    for (const answer of answers) {
      const http = createDirectHttpCarrier({
        baseUrl: 'https://coordinator.example.com',
        fetch: async () => answer,
        timeoutMs: 5,
      });
      await expect(http.exchange(Uint8Array.of(1))).rejects.toThrow('timed out');
    }
  });
});
