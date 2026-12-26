import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/session.json' with { type: 'json' };
import { fromBase64Strict, fromHex, toHex } from '../bytes';
import type { HpkeRecipientContext, HpkeSenderContext } from '../crypto/provider';
import { parseSignedObject } from '../protocol/signed-object';
import { bytes } from '../../test/signed-object.fixtures';
import { vectorProvider } from '../../test/vector-provider';
import {
  type SessionChannelInit,
  FRAME_LIMIT,
  InitiatorSession,
  ResponderSession,
  SessionFrameError,
} from './channel';
import { MAX_FRAME_LENGTH, MAX_PAYLOAD, openFrame, parseFrame, sealFrame } from './frame';
import {
  type SessionRequest,
  type SessionResponse,
  encodeSessionRequest,
  encodeSessionResponse,
} from './message';

const objects: Record<string, string> = vector.objects;
const object = (name: string) => bytes(objects[name] ?? '');
const { handshake } = vector;
const SESSION = fromHex(handshake.session_id);
const ascii = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));

const REQUEST: SessionRequest = {
  method: 'GET',
  path: '/jobs',
  contentType: null,
  body: new Uint8Array(0),
};
const RESPONSE: SessionResponse = {
  status: 200,
  contentType: 'application/json',
  body: ascii('{}'),
};

/** What a session call gave: its event, or the refusal's reason, or "ended". */
async function outcome<T>(promise: Promise<T>): Promise<T | string> {
  try {
    return await promise;
  } catch (error) {
    if (!(error instanceof SessionFrameError)) throw error;
    const { failure } = error;
    return failure.kind === 'rejected' ? failure.reason : failure.kind;
  }
}

/** A throwaway sending context for the direction a test does not open. */
async function throwawaySender(info: Uint8Array): Promise<HpkeSenderContext> {
  const { publicKey } = await vectorProvider.generateDecapsulationKey();
  return (await vectorProvider.setupSender(publicKey, info)).context;
}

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
/** The JSON's inferred union of step shapes does not narrow, so steps are read as this shape. */
interface Step {
  expect: string;
  object: string;
  message?: string;
  request?: VectorRequest;
  response?: VectorResponse;
}
interface Case {
  name: string;
  side: string;
  steps: Step[];
}
const cases = vector.cases as unknown as Case[];
const requestCases = cases.filter((c) => c.side === 'requests');
const responseCases = cases.filter((c) => c.side === 'responses');

const ranCases = new Set<string>();
const usedObjects = new Set<string>();

/**
 * A second context for the direction a session opens, set up from the same key, encapsulation and
 * info. The test opens in it each frame the session opened, in the same order, so the two stay in
 * step and the test reads the plaintext message bytes the session took: the hex of a frame's
 * payload.
 */
async function plaintextReader(seed: string, encapsulation: Uint8Array, info: string) {
  const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(seed));
  const context = await vectorProvider.setupRecipient(privateKey, encapsulation, fromHex(info));
  return async (frame: Uint8Array) => toHex(await openFrame(context, parseFrame(frame)));
}

/**
 * The responder's session once the handshake's finish opened it: the i2r context set up with Kr
 * from the finish frame's encapsulation and the handshake's i2r info, the finish opened as frame 0.
 * Its responses are sealed in a throwaway r2i context, which nothing here opens. With it, a
 * plaintext reader past the finish.
 */
async function vectorResponder() {
  const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.kr_seed));
  const finish = parseFrame(object('finish'));
  expect(finish.header).toEqual({ type: 'finish', sessionId: SESSION, counter: 0 });
  if (!finish.encapsulation) throw new Error('the finish has no encapsulation');
  const recipient = await vectorProvider.setupRecipient(
    privateKey,
    finish.encapsulation,
    fromHex(handshake.i2r_info),
  );
  const finishObject = parseSignedObject(await openFrame(recipient, finish));
  expect(finishObject.header.objectType).toBe('session-finish');
  usedObjects.add(handshake.finish);
  const plaintext = await plaintextReader(vector.kr_seed, finish.encapsulation, handshake.i2r_info);
  await plaintext(object('finish'));
  const session = new ResponderSession({
    sessionId: SESSION,
    sender: await throwawaySender(fromHex(handshake.r2i_info)),
    recipient,
    sent: 0,
    received: 1,
  });
  return { session, plaintext };
}

/**
 * The initiator's session once it checked the handshake's accept: the r2i context set up with Ki
 * from the accept's encapsulation and the handshake's r2i info. The accept is not verified here;
 * its body is read with JSON.parse for the encapsulation alone. Its requests are sealed in a
 * throwaway i2r context, from frame 1, as the finish was frame 0. With it, a plaintext reader.
 */
async function vectorInitiator() {
  const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.ki_seed));
  const accept = parseSignedObject(object('accept'));
  expect(accept.header.objectType).toBe('session-accept');
  const body: { hello_hash: string; encapsulation: string } = JSON.parse(
    String.fromCharCode(...accept.body),
  );
  expect(toHex(fromBase64Strict(body.hello_hash) ?? new Uint8Array(0))).toBe(handshake.hello_hash);
  const encapsulation = fromBase64Strict(body.encapsulation);
  if (!encapsulation) throw new Error('the accept has no encapsulation');
  const recipient = await vectorProvider.setupRecipient(
    privateKey,
    encapsulation,
    fromHex(handshake.r2i_info),
  );
  usedObjects.add(handshake.accept);
  const session = new InitiatorSession({
    sessionId: SESSION,
    sender: await throwawaySender(fromHex(handshake.i2r_info)),
    recipient,
    sent: 1,
    received: 0,
  });
  return {
    session,
    plaintext: await plaintextReader(vector.ki_seed, encapsulation, handshake.r2i_info),
  };
}

const requestOf = (fields: VectorRequest): SessionRequest => ({
  method: fields.method,
  path: fields.path,
  contentType: fields.content_type ?? null,
  body: bytes(fields.body),
});
const responseOf = (fields: VectorResponse): SessionResponse => ({
  status: fields.status,
  contentType: fields.content_type ?? null,
  body: bytes(fields.body),
});

// As the engine's SessionVectorTests: each case's steps given in order to a fresh session.
describe('session vectors, requests side', () => {
  it.each(requestCases.map((c) => [c.name, c] as const))('%s', async (name, vectorCase) => {
    const { session: responder, plaintext } = await vectorResponder();
    for (const step of vectorCase.steps) {
      const result = await outcome(responder.open(object(step.object)));
      usedObjects.add(step.object);
      if (step.expect === 'opened') {
        if (!step.request || !step.message) throw new Error(`${name}: no message`);
        expect(result).toEqual({ kind: 'request', request: requestOf(step.request) });
        // The message bytes the frame carried, and the decoded request encoded again.
        expect(await plaintext(object(step.object))).toBe(step.message);
        if (typeof result === 'string' || result.kind !== 'request') continue;
        expect(toHex(encodeSessionRequest(result.request) ?? new Uint8Array(0))).toBe(step.message);
        await responder.seal(RESPONSE);
      } else if (step.expect === 'closed') {
        expect(result).toEqual({ kind: 'closed' });
      } else {
        expect(result).toBe(step.expect);
      }
    }
    ranCases.add(name);
  });
});

describe('session vectors, responses side', () => {
  it.each(responseCases.map((c) => [c.name, c] as const))('%s', async (name, vectorCase) => {
    const { session: initiator, plaintext } = await vectorInitiator();
    let inFlight = false;
    for (const step of vectorCase.steps) {
      if (!inFlight) await initiator.seal(REQUEST);
      inFlight = true;
      const result = await outcome(initiator.open(object(step.object)));
      usedObjects.add(step.object);
      if (step.expect === 'opened') {
        if (!step.response || !step.message) throw new Error(`${name}: no message`);
        expect(result).toEqual({ kind: 'response', response: responseOf(step.response) });
        // The message bytes the frame carried, and the decoded response encoded again.
        expect(await plaintext(object(step.object))).toBe(step.message);
        if (typeof result === 'string' || result.kind !== 'response') continue;
        expect(toHex(encodeSessionResponse(result.response) ?? new Uint8Array(0))).toBe(
          step.message,
        );
        inFlight = false;
      } else if (step.expect === 'closed') {
        expect(result).toEqual({ kind: 'closed' });
      } else {
        expect(result).toBe(step.expect);
      }
    }
    ranCases.add(name);
  });
});

describe('session vectors, coverage', () => {
  it('ran every requests and responses case, and used every object they name', () => {
    expect(requestCases).toHaveLength(15);
    expect(responseCases).toHaveLength(5);
    expect(ranCases).toEqual(new Set([...requestCases, ...responseCases].map((c) => c.name)));
    const named = new Set(
      [...requestCases, ...responseCases].flatMap((c) => c.steps.map((step) => step.object)),
    );
    expect(usedObjects).toEqual(new Set([...named, handshake.finish, handshake.accept]));
    expect(named.size).toBe(18);
  });

  it('reached every outcome of an open session', () => {
    const outcomes = new Set(
      [...requestCases, ...responseCases].flatMap((c) => c.steps.map((step) => step.expect)),
    );
    expect(outcomes).toEqual(
      new Set([
        'opened',
        'closed',
        'ended',
        'malformed_frame',
        'wrong_session',
        'unexpected_frame_type',
        'counter_out_of_order',
        'frame_unseal_failed',
        'invalid_padding',
        'invalid_message',
      ]),
    );
  });
});

const { setTimeout } = globalThis as unknown as {
  setTimeout(callback: (value: unknown) => void, ms: number): unknown;
};

/** Counts the provider calls running at once, and the releases. */
class Tracker {
  active = 0;
  mostActive = 0;
  releases = 0;

  async call<T>(task: () => Promise<T>): Promise<T> {
    this.active++;
    this.mostActive = Math.max(this.mostActive, this.active);
    try {
      // A turn of the timer, so that an unserialized caller would overlap.
      await new Promise((resolve) => setTimeout(resolve, 1));
      return await task();
    } finally {
      this.active--;
    }
  }

  sender(context: HpkeSenderContext): HpkeSenderContext {
    return {
      seal: (aad, plaintext) => this.call(() => context.seal(aad, plaintext)),
      release: () => {
        this.releases++;
        return context.release();
      },
    };
  }

  recipient(context: HpkeRecipientContext): HpkeRecipientContext {
    return {
      open: (aad, ciphertext) => this.call(() => context.open(aad, ciphertext)),
      release: () => {
        this.releases++;
        return context.release();
      },
    };
  }
}

/** One direction's two contexts, to a throwaway X-Wing key. */
async function direction(label: string) {
  const info = ascii(label);
  const { privateKey, publicKey } = await vectorProvider.generateDecapsulationKey();
  const sender = await vectorProvider.setupSender(publicKey, info);
  const recipient = await vectorProvider.setupRecipient(privateKey, sender.encapsulation, info);
  return { sender: sender.context, recipient };
}

/** Both sides of a session over throwaway keys, every context tracked. */
async function sessions(counters: { i2r?: number; r2i?: number } = {}) {
  const tracker = new Tracker();
  const i2r = await direction('i2r');
  const r2i = await direction('r2i');
  const i2rStart = counters.i2r ?? 0;
  const r2iStart = counters.r2i ?? 0;
  const initiator = new InitiatorSession({
    sessionId: SESSION,
    sender: tracker.sender(i2r.sender),
    recipient: tracker.recipient(r2i.recipient),
    sent: i2rStart,
    received: r2iStart,
  });
  const responder = new ResponderSession({
    sessionId: SESSION,
    sender: tracker.sender(r2i.sender),
    recipient: tracker.recipient(i2r.recipient),
    sent: r2iStart,
    received: i2rStart,
  });
  return { initiator, responder, tracker };
}

/** A responder whose initiator is the test itself, sealing raw frames in the i2r context. */
async function rawResponder() {
  const i2r = await direction('i2r');
  const r2i = await direction('r2i');
  const responder = new ResponderSession({
    sessionId: SESSION,
    sender: r2i.sender,
    recipient: i2r.recipient,
    sent: 0,
    received: 0,
  });
  let counter = 0;
  const seal = async (type: 'request' | 'close', payload: Uint8Array, at = counter++) => {
    const frame = await sealFrame(i2r.sender, { type, sessionId: SESSION, counter: at }, payload);
    if (!frame) throw new Error('not sealed');
    return frame;
  };
  return { responder, seal };
}

async function exchange(initiator: InitiatorSession, responder: ResponderSession) {
  const event = await responder.open(await initiator.seal(REQUEST));
  expect(event).toEqual({ kind: 'request', request: REQUEST });
  expect(await initiator.open(await responder.seal(RESPONSE))).toEqual({
    kind: 'response',
    response: RESPONSE,
  });
}

describe('InitiatorSession and ResponderSession', () => {
  it('carry requests and responses, one exchange at a time, and a close each way', async () => {
    const { initiator, responder } = await sessions();
    for (let index = 0; index < 3; index++) await exchange(initiator, responder);
    const close = await initiator.close();
    if (!close) throw new Error('no close');
    expect(initiator.end).toBe('closed');
    expect(await responder.open(close)).toEqual({ kind: 'closed' });
    expect(responder.end).toBe('peer_closed');

    const other = await sessions();
    await exchange(other.initiator, other.responder);
    const byResponder = await other.responder.close();
    if (!byResponder) throw new Error('no close');
    expect(await other.initiator.open(byResponder)).toEqual({ kind: 'closed' });
    expect([other.initiator.end, other.responder.end]).toEqual(['peer_closed', 'closed']);
  });

  it('take a close while a request is in flight', async () => {
    const { initiator, responder } = await sessions();
    const request = await initiator.seal(REQUEST);
    await responder.open(request);
    const close = await responder.close();
    if (!close) throw new Error('no close');
    expect(await initiator.open(close)).toEqual({ kind: 'closed' });
  });

  it('copy the session id', async () => {
    const { initiator } = await sessions();
    initiator.sessionId.fill(0);
    expect(initiator.sessionId).toEqual(SESSION);
  });
});

describe('turns (session.md, property 8)', () => {
  it('refuse a second request while one is in flight, changing nothing', async () => {
    const { initiator, responder } = await sessions();
    const first = await initiator.seal(REQUEST);
    for (let index = 0; index < 3; index++) {
      expect(await outcome(initiator.seal(REQUEST))).toBe('out_of_turn');
    }
    expect(await responder.open(first)).toEqual({ kind: 'request', request: REQUEST });
    expect(await initiator.open(await responder.seal(RESPONSE))).toMatchObject({
      kind: 'response',
    });
    // The refused seals took no counter: the next request is frame 1 and opens.
    const second = await initiator.seal(REQUEST);
    expect(parseFrame(second).header.counter).toBe(1);
    expect(await responder.open(second)).toMatchObject({ kind: 'request' });
  });

  it('refuse all but one of concurrent requests', async () => {
    const { initiator, responder } = await sessions();
    const results = await Promise.all([1, 2, 3].map(() => outcome(initiator.seal(REQUEST))));
    const frames = results.filter((result) => result instanceof Uint8Array);
    expect(frames).toHaveLength(1);
    expect(results.filter((result) => result === 'out_of_turn')).toHaveLength(2);
    expect(await responder.open(frames[0] as Uint8Array)).toMatchObject({ kind: 'request' });
  });

  it('refuse a response with no request waiting, and take none at the initiator unasked', async () => {
    const { initiator, responder } = await sessions();
    expect(await outcome(responder.seal(RESPONSE))).toBe('out_of_turn');
    await responder.open(await initiator.seal(REQUEST));
    const response = await responder.seal(RESPONSE);
    expect(await outcome(responder.seal(RESPONSE))).toBe('out_of_turn');
    expect(await initiator.open(response)).toMatchObject({ kind: 'response' });
    expect(await outcome(initiator.open(response))).toBe('unexpected_frame_type');
  });

  it('refuse a second request at the responder while it answers', async () => {
    const { responder, seal } = await rawResponder();
    const payload = encodeSessionRequest(REQUEST) ?? new Uint8Array(0);
    expect(await responder.open(await seal('request', payload))).toMatchObject({ kind: 'request' });
    const second = await seal('request', payload);
    expect(await outcome(responder.open(second))).toBe('unexpected_frame_type');
    await responder.seal(RESPONSE);
    expect(await responder.open(second)).toMatchObject({ kind: 'request' });
  });
});

describe('refused frames', () => {
  it('change nothing, after any number of refusals', async () => {
    const { initiator, responder } = await sessions();
    const request = await initiator.seal(REQUEST);
    const tampered = new Uint8Array(request);
    tampered[tampered.length - 1] = (tampered.at(-1) ?? 0) ^ 1;
    const otherSession = new Uint8Array(request);
    otherSession[3] = (otherSession[3] ?? 0) ^ 1;
    const later = new Uint8Array(request);
    later[22] = 9;
    const refusals: [Uint8Array, string][] = [
      [request.subarray(0, -1), 'malformed_frame'],
      [otherSession, 'wrong_session'],
      [later, 'counter_out_of_order'],
      [tampered, 'frame_unseal_failed'],
    ];
    for (let round = 0; round < 25; round++) {
      for (const [frame, reason] of refusals) {
        expect(await outcome(responder.open(frame))).toBe(reason);
      }
    }
    expect(responder.end).toBeNull();
    expect(await responder.open(request)).toEqual({ kind: 'request', request: REQUEST });
    expect(await outcome(responder.open(request))).toBe('unexpected_frame_type');
  });

  it('refuse input that is not a Uint8Array, changing nothing', async () => {
    const { initiator, responder } = await sessions();
    const request = await initiator.seal(REQUEST);
    await expect(responder.open(Array.from(request) as never)).rejects.toThrow(TypeError);
    expect(await responder.open(request)).toMatchObject({ kind: 'request' });
  });

  it('refuse a request that breaks a rule, or is too large, sealing nothing', async () => {
    const { initiator, responder } = await sessions();
    expect(await outcome(initiator.seal({ ...REQUEST, method: 'get' }))).toBe('invalid_message');
    // short("GET"), long("/"), short("a") and the body's u32 length take 15 bytes.
    const largest = {
      ...REQUEST,
      path: '/',
      contentType: 'a',
      body: new Uint8Array(MAX_PAYLOAD - 15),
    };
    const tooLarge = { ...largest, body: new Uint8Array(MAX_PAYLOAD - 14) };
    expect(await outcome(initiator.seal(tooLarge))).toBe('message_too_large');
    const frame = await initiator.seal(largest);
    expect(frame).toHaveLength(MAX_FRAME_LENGTH - 4 - 1120);
    expect(parseFrame(frame).header.counter).toBe(0);
    expect(await responder.open(frame)).toMatchObject({ kind: 'request' });
    expect(await outcome(responder.seal({ ...RESPONSE, status: 600 }))).toBe('invalid_message');
  });
});

describe('ending', () => {
  it('seals and opens nothing once ended, and closes only once', async () => {
    const { initiator, responder } = await sessions();
    const request = await initiator.seal(REQUEST);
    const close = await initiator.close();
    expect(await initiator.close()).toBeNull();
    expect(await outcome(initiator.seal(REQUEST))).toBe('ended');
    expect(await outcome(initiator.open(request))).toBe('ended');
    await responder.open(request);
    if (!close) throw new Error('no close');
    expect(await outcome(responder.open(close))).toEqual({ kind: 'closed' });
    expect(await outcome(responder.seal(RESPONSE))).toBe('ended');
    expect(await outcome(responder.open(request))).toBe('ended');
    expect(await responder.close()).toBeNull();
  });

  it('ends at a frame that opens and breaks the rules, as frame_rejected', async () => {
    for (const [type, payload, reason] of [
      ['request', Uint8Array.of(0xff), 'invalid_message'],
      ['close', ascii('x'), 'invalid_message'],
    ] as const) {
      const { responder, seal } = await rawResponder();
      expect(await outcome(responder.open(await seal(type, payload)))).toBe(reason);
      expect(responder.end).toBe('frame_rejected');
      expect(await outcome(responder.open(await seal('request', new Uint8Array(0))))).toBe('ended');
      expect(await responder.close()).toBeNull();
    }
  });

  it('ends at frame_limit: 2^32 frames sealed in one direction', async () => {
    const { initiator, responder } = await sessions({ i2r: FRAME_LIMIT - 1 });
    const last = await initiator.seal(REQUEST);
    expect(parseFrame(last).header.counter).toBe(0xffffffff);
    expect(await responder.open(last)).toMatchObject({ kind: 'request' });
    expect(await initiator.open(await responder.seal(RESPONSE))).toMatchObject({
      kind: 'response',
    });
    expect(await outcome(initiator.seal(REQUEST))).toBe('ended');
    expect(initiator.end).toBe('frame_limit');
    expect(await outcome(responder.open(last))).toBe('ended');
    expect(responder.end).toBe('frame_limit');
  });

  it('closes with no frame at the limit', async () => {
    const { initiator } = await sessions({ i2r: FRAME_LIMIT });
    expect(await initiator.close()).toBeNull();
    expect(initiator.end).toBe('frame_limit');
  });

  it('ends as closed when the provider fails while sealing', async () => {
    const r2i = await direction('r2i');
    const failing: HpkeSenderContext = {
      seal: async () => {
        throw new Error('library fault');
      },
      release: async () => undefined,
    };
    const initiator = new InitiatorSession({
      sessionId: SESSION,
      sender: failing,
      recipient: r2i.recipient,
      sent: 0,
      received: 0,
    });
    expect(await outcome(initiator.seal(REQUEST))).toBe('ended');
    expect(initiator.end).toBe('closed');
  });

  it('releases both contexts once a session ends, and not before', async () => {
    const { initiator, responder, tracker } = await sessions();
    await exchange(initiator, responder);
    expect(tracker.releases).toBe(0);
    const close = await initiator.close();
    expect(tracker.releases).toBe(2);
    if (!close) throw new Error('no close');
    await responder.open(close);
    expect(tracker.releases).toBe(4);
  });
});

describe('serialization', () => {
  it('opens concurrent frames one at a time, in the order given', async () => {
    const { responder, seal } = await rawResponder();
    const payload = encodeSessionRequest(REQUEST) ?? new Uint8Array(0);
    const first = await seal('request', payload);
    const close = await seal('close', new Uint8Array(0));
    // The close (frame 1) comes first and is out of order; then the request opens; then the same
    // request again finds the responder answering.
    const results = await Promise.all([
      outcome(responder.open(close)),
      outcome(responder.open(first)),
      outcome(responder.open(first)),
    ]);
    expect(results).toEqual([
      'counter_out_of_order',
      { kind: 'request', request: REQUEST },
      'unexpected_frame_type',
    ]);
  });

  it('runs no two provider calls of a session at once', async () => {
    const { initiator, responder, tracker } = await sessions();
    const request = await initiator.seal(REQUEST);
    const opened = await Promise.all([
      outcome(responder.open(request)),
      outcome(responder.open(request)),
      outcome(responder.seal(RESPONSE)),
      outcome(initiator.seal(REQUEST)),
      outcome(responder.close()),
    ]);
    expect(opened[0]).toMatchObject({ kind: 'request' });
    expect(opened[1]).toBe('unexpected_frame_type');
    expect(opened[2]).toBeInstanceOf(Uint8Array);
    expect(opened[3]).toBe('out_of_turn');
    expect(opened[4]).toBeInstanceOf(Uint8Array);
    expect(responder.end).toBe('closed');
    // Each side's calls never overlapped; the two sides share one tracker, so this bounds both.
    expect(tracker.mostActive).toBe(1);
  });
});

describe('session setup', () => {
  it.each([
    ['a session id of 15 bytes', { sessionId: SESSION.subarray(1) }, RangeError],
    ['a session id that is no Uint8Array', { sessionId: Array.from(SESSION) }, TypeError],
    ['a counter above 2^32', { sent: FRAME_LIMIT + 1 }, RangeError],
    ['a negative counter', { received: -1 }, RangeError],
    ['a fractional counter', { sent: 0.5 }, RangeError],
    ['a counter that is no number', { received: 1n }, TypeError],
    ['no sender', { sender: null }, TypeError],
    ['no recipient', { recipient: undefined }, TypeError],
  ])('refuses %s', async (_, change, error) => {
    const r2i = await direction('r2i');
    const init = {
      sessionId: SESSION,
      sender: r2i.sender,
      recipient: r2i.recipient,
      sent: 0,
      received: 0,
      ...change,
    } as unknown as SessionChannelInit;
    expect(() => new InitiatorSession(init)).toThrow(error);
    expect(() => new ResponderSession(init)).toThrow(error);
  });
});
