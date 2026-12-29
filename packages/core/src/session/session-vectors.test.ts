import { beforeAll, describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/session.json' with { type: 'json' };
import { concatBytes, equalBytes, fromBase64Strict, fromHex, toHex } from '../bytes';
import type { HpkeSenderContext } from '../crypto/provider';
import { contentHash, parseSignedObject } from '../protocol/signed-object';
import {
  type CompositeKey,
  bytes,
  compositeKey,
  ManualClock,
  MemoryReplayStore,
} from '../../test/signed-object.fixtures';
import { SessionClock } from '../../test/session-clock';
import { PendingSession, SessionResponder } from '../../test/session-responder';
import { vectorRoster } from '../../test/session-roster.fixture';
import { vectorProvider } from '../../test/vector-provider';
import { InitiatorSession, ResponderSession, SessionFrameError } from './channel';
import { openFrame, parseFrame } from './frame';
import {
  ACCEPT_BODY,
  FINISH_BODY,
  decodeHandshakeBody,
  HandshakeVerifier,
  i2rInfo,
  isResponderService,
  type ResponderService,
  serviceAudience,
  SessionRejection,
  sessionIdOf,
} from './handshake';
import { SessionInitiator } from './initiator';
import type { SessionRosterSnapshot } from './roster-port';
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
  /** On an accepted accept: the maximum age it states, absent when it states none. */
  max_age_seconds?: number;
}
/** The optional members, read only through optional(), as each is JSON of no known type. */
interface Case {
  name: string;
  side: string;
  /** An accept or finish case's hello, when not the handshake's. */
  hello?: unknown;
  /** A finish case's accept, when not the handshake's; it was made with Kr too. */
  accept?: unknown;
  /** A hello case's responder, the roster id that checks its steps, when not the file's. */
  responder?: unknown;
  /** The service the steps are checked for: coordinator when absent. */
  service?: unknown;
  /** A roster accepted after the file's, which is then both parties' roster for the case. */
  roster?: unknown;
  steps: Step[];
}
const cases = vector.cases as unknown as Case[];

type OptionalMember = 'hello' | 'accept' | 'responder' | 'service' | 'roster';

/** A case member that is a string or absent, as the engine decodes one: null is absent. */
function optional(vectorCase: Case, member: OptionalMember): string | undefined {
  const value = vectorCase[member];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') throw new Error(`${vectorCase.name}: ${member} is no string`);
  return value;
}

/**
 * The service a case names, as the engine's checkedService. Only hello, accept and finish cases
 * name one or a roster, a hello case alone a responder and a finish case alone an accept: a case
 * naming what its side does not read is refused, so it cannot seem to check what it does not.
 */
function checkedService(vectorCase: Case): ResponderService {
  const { name, side } = vectorCase;
  const exchange = side === 'requests' || side === 'responses';
  const unread = [
    ['service', optional(vectorCase, 'service') !== undefined && exchange],
    ['roster', optional(vectorCase, 'roster') !== undefined && exchange],
    ['responder', optional(vectorCase, 'responder') !== undefined && side !== 'hello'],
    ['accept', optional(vectorCase, 'accept') !== undefined && side !== 'finish'],
  ]
    .filter(([, named]) => named)
    .map(([member]) => member);
  if (unread.length > 0) throw new Error(`${name}: ${side} case names ${unread.join(', ')}`);
  const service = optional(vectorCase, 'service');
  if (service === undefined) return 'coordinator';
  if (!isResponderService(service)) throw new Error(`${name}: no service ${service}`);
  return service;
}

const requestCases = cases.filter((c) => c.side === 'requests');
const responseCases = cases.filter((c) => c.side === 'responses');
const acceptCases = cases.filter((c) => c.side === 'accept');
const helloCases = cases.filter((c) => c.side === 'hello');
const finishCases = cases.filter((c) => c.side === 'finish');

const ranCases = new Set<string>();
const usedObjects = new Set<string>();
/** The accept cases whose accepted step's finish the test opened with Kr and checked. */
const finishesOpened = new Set<string>();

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
    expect(checkedService(vectorCase)).toBe('coordinator');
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
    expect(checkedService(vectorCase)).toBe('coordinator');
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

/** A handshake call's refusal reason, or what it answered. */
async function rejection<T>(promise: Promise<T>): Promise<T | string> {
  try {
    return await promise;
  } catch (error) {
    if (error instanceof SessionRejection) return error.reason;
    throw error;
  }
}

/** The vectors' clock: every step is checked at `now`. */
const vectorClock = () => new ManualClock(BigInt(vector.now));

/** Both parties' roster for each roster a case names, and for none: the file's rosters alone. */
const rosters = new Map<string | undefined, SessionRosterSnapshot>();
/** No identity key is in the vectors, so the finish and the accepts are signed with throwaways. */
let throwawayInitiatorKey: CompositeKey;
let throwawayResponderKey: CompositeKey;
beforeAll(async () => {
  throwawayInitiatorKey = await compositeKey();
  throwawayResponderKey = await compositeKey();
});

/** Both parties' roster for `vectorCase`: the file's rosters, then the one it names, if any. */
async function rosterOf(vectorCase: Case): Promise<SessionRosterSnapshot> {
  const extra = optional(vectorCase, 'roster');
  const held = rosters.get(extra);
  if (held) return held;
  const read = await vectorRoster(extra);
  for (const name of read.names) usedObjects.add(name);
  rosters.set(extra, read.snapshot);
  return read.snapshot;
}

/** The responder a hello names, read here with JSON.parse. */
function responderNamed(hello: Uint8Array): string {
  const body = JSON.parse(String.fromCharCode(...parseSignedObject(hello).body)) as {
    responder: string;
  };
  return body.responder;
}

/** The session id of the hello `helloName`: the handshake's as the vectors give it, or its own. */
async function sessionIdOfHello(helloName: string): Promise<string> {
  if (helloName === handshake.hello) return handshake.session_id;
  return toHex(
    sessionIdOf(await contentHash(vectorProvider, parseSignedObject(object(helloName)))),
  );
}

/**
 * The initiator that sent `helloName` for `service`, with Ki from ki_seed. The responder is the one
 * the hello names; the initiator checks the accept under `roster`.
 */
async function vectorHandshake(
  helloName: string,
  service: ResponderService,
  roster: SessionRosterSnapshot,
) {
  const hello = object(helloName);
  usedObjects.add(helloName);
  const ki = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.ki_seed));
  return SessionInitiator.fromSignedHello(hello, ki, {
    crypto: vectorProvider,
    identity: { id: vector.initiator, key: throwawayInitiatorKey.handle },
    responder: responderNamed(hello),
    service,
    roster,
    clock: new SessionClock(BigInt(vector.now)),
  });
}

/**
 * The finish the initiator sealed for an accept made with Kr, opened with Kr from kr_seed under
 * that accept's i2r info, and the transcript hash recomputed from the frame's own encapsulation.
 */
async function openOwnFinish(frame: Uint8Array, hello: Uint8Array, accept: Uint8Array) {
  const finish = parseFrame(frame);
  if (!finish.encapsulation) throw new Error('the finish has no encapsulation');
  const helloHash = await contentHash(vectorProvider, parseSignedObject(hello));
  const acceptHash = await contentHash(vectorProvider, parseSignedObject(accept));
  const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.kr_seed));
  const recipient = await vectorProvider.setupRecipient(
    privateKey,
    finish.encapsulation,
    i2rInfo(helloHash, acceptHash),
  );
  const signed = parseSignedObject(await openFrame(recipient, finish));
  const expected = await vectorProvider.sha256(
    concatBytes(helloHash, acceptHash, await vectorProvider.sha256(finish.encapsulation)),
  );
  return { signed, expected, acceptHash };
}

describe('session vectors, accept side', () => {
  it.each(acceptCases.map((c) => [c.name, c] as const))('%s', async (name, vectorCase) => {
    const service = checkedService(vectorCase);
    const helloName = optional(vectorCase, 'hello') ?? handshake.hello;
    const initiator = await vectorHandshake(helloName, service, await rosterOf(vectorCase));
    const sessionId = await sessionIdOfHello(helloName);
    const { publicKey: kr } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.kr_seed));
    for (const step of vectorCase.steps) {
      const accept = object(step.object);
      usedObjects.add(step.object);
      const result = await rejection(initiator.accept(accept));
      if (step.expect !== 'accepted') {
        expect(result).toBe(step.expect);
        continue;
      }
      if (typeof result === 'string') throw new Error(`${name}: refused as ${result}`);
      expect(toHex(result.session.sessionId)).toBe(sessionId);
      expect(result.acceptedUnderDevelopmentKey).toBe(true);
      expect(result.maxAgeSeconds).toBe(step.max_age_seconds ?? null);
      const finish = parseFrame(result.finish);
      expect(finish.header).toEqual({ type: 'finish', sessionId: fromHex(sessionId), counter: 0 });
      const acceptKey = decodeHandshakeBody(parseSignedObject(accept).body, ACCEPT_BODY).public_key;
      if (equalBytes(acceptKey, kr)) {
        // An accept made with the Kr of kr_seed, as the handshake's and the routed one are. The
        // finish opens under it in the i2r context, and holds the initiator's finish of this
        // transcript, addressed to the hello's audience: coordinator, or a routed responder's id.
        const hello = object(helloName);
        const { signed, expected, acceptHash } = await openOwnFinish(result.finish, hello, accept);
        if (step.object === handshake.accept) {
          expect(toHex(acceptHash)).toBe(handshake.accept_hash);
        }
        expect(signed.header).toMatchObject({
          objectType: 'session-finish',
          signer: { kind: 'roster-key', id: vector.initiator },
          presenceSigner: null,
          audience: parseSignedObject(hello).header.audience,
          issuedAt: BigInt(vector.now),
          expiresAt: BigInt(vector.now) + 120n,
        });
        expect(decodeHandshakeBody(signed.body, FINISH_BODY).transcript_hash).toEqual(expected);
        finishesOpened.add(name);
      }
      if (step.object === handshake.accept) {
        // The r2i context opens the responder's first response.
        await result.session.seal(REQUEST);
        expect(await outcome(result.session.open(object('response-1')))).toMatchObject({
          kind: 'response',
        });
      }
      // Once one accept has passed, any other is pending_ended.
      expect(await rejection(initiator.accept(accept))).toBe('pending_ended');
    }
    ranCases.add(name);
  });

  it("recomputes the vectors' transcript hash from their finish frame", async () => {
    const { encapsulation } = parseFrame(object(handshake.finish));
    if (!encapsulation) throw new Error('the finish has no encapsulation');
    const hash = await vectorProvider.sha256(
      concatBytes(
        fromHex(handshake.hello_hash),
        fromHex(handshake.accept_hash),
        await vectorProvider.sha256(encapsulation),
      ),
    );
    expect(toHex(hash)).toBe(handshake.transcript_hash);
  });
});

describe('session vectors, hello side', () => {
  it.each(helloCases.map((c) => [c.name, c] as const))('%s', async (name, vectorCase) => {
    const service = checkedService(vectorCase);
    // A replay store of the case's own.
    const responder = new SessionResponder({
      crypto: vectorProvider,
      identity: {
        id: optional(vectorCase, 'responder') ?? vector.responder,
        key: throwawayResponderKey.handle,
      },
      service,
      roster: await rosterOf(vectorCase),
      clock: vectorClock(),
      replayStore: new MemoryReplayStore(),
    });
    for (const step of vectorCase.steps) {
      const result = await rejection(responder.accept(object(step.object)));
      usedObjects.add(step.object);
      if (step.expect === 'accepted') {
        if (typeof result === 'string') throw new Error(`${name}: refused as ${result}`);
        expect(result.initiator).toBe(vector.initiator);
        expect(toHex(result.sessionId)).toBe(await sessionIdOfHello(step.object));
      } else {
        expect(result).toBe(step.expect);
      }
    }
    ranCases.add(name);
  });
});

/**
 * The responder's pending session of `helloName` and `acceptName` for `service`, holding Kr from
 * kr_seed, which checks the finish under `roster` to the hello's audience for its service. Its own
 * accept's r2i context is not in the vectors, so it answers in a throwaway one.
 */
async function vectorPending(
  helloName: string,
  acceptName: string,
  service: ResponderService,
  roster: SessionRosterSnapshot,
): Promise<PendingSession> {
  usedObjects.add(helloName);
  usedObjects.add(acceptName);
  const hello = object(helloName);
  const helloHash = await contentHash(vectorProvider, parseSignedObject(hello));
  const audience = serviceAudience(service, responderNamed(hello));
  return new PendingSession({
    crypto: vectorProvider,
    verifier: new HandshakeVerifier(vectorProvider, roster, vectorClock(), audience),
    accept: object(acceptName),
    sessionId: sessionIdOf(helloHash),
    initiator: vector.initiator,
    kr: await vectorProvider.decapsulationKeyFromSeed(bytes(vector.kr_seed)),
    sender: await throwawaySender(fromHex(handshake.r2i_info)),
    helloHash,
    acceptHash: await contentHash(vectorProvider, parseSignedObject(object(acceptName))),
  });
}

describe('session vectors, finish side', () => {
  it.each(finishCases.map((c) => [c.name, c] as const))('%s', async (name, vectorCase) => {
    const service = checkedService(vectorCase);
    const helloName = optional(vectorCase, 'hello') ?? handshake.hello;
    const acceptName = optional(vectorCase, 'accept') ?? handshake.accept;
    const pending = await vectorPending(helloName, acceptName, service, await rosterOf(vectorCase));
    for (const step of vectorCase.steps) {
      const result = await rejection(pending.finish(object(step.object)));
      usedObjects.add(step.object);
      if (step.expect === 'opened') {
        if (typeof result === 'string') throw new Error(`${name}: refused as ${result}`);
        expect(result.end).toBeNull();
        expect(toHex(result.sessionId)).toBe(await sessionIdOfHello(helloName));
        // The vectors hold request frames of the handshake's session alone.
        if (helloName !== handshake.hello || acceptName !== handshake.accept) continue;
        // Open: the initiator's first request, frame 1, opens next.
        expect(await outcome(result.open(object('request-1')))).toMatchObject({
          kind: 'request',
        });
      } else {
        expect(result).toBe(step.expect);
      }
    }
    ranCases.add(name);
  });
});

describe('session vectors, coverage', () => {
  it('ran every case of the file, and used every object it holds', () => {
    expect(helloCases).toHaveLength(20);
    expect(acceptCases).toHaveLength(40);
    expect(finishCases).toHaveLength(17);
    expect(requestCases).toHaveLength(17);
    expect(responseCases).toHaveLength(12);
    expect(cases).toHaveLength(106);
    expect(ranCases).toEqual(new Set(cases.map((c) => c.name)));
    expect(ranCases.size).toBe(106);
    expect(usedObjects).toEqual(new Set(Object.keys(objects)));
    expect(usedObjects.size).toBe(101);
  });

  it("opened the initiator's finish for the handshake's accept and the routed one", () => {
    expect(finishesOpened).toEqual(new Set(['accept', 'accept-after-an-accept', 'routed-accept']));
    expect(parseSignedObject(object('routed-hello')).header.audience).toBe('linux-1');
  });

  it('refuses a case that names what its side does not read, as the engine does', () => {
    const refused: Case[] = [
      { name: 'a', side: 'requests', service: 'model', steps: [] },
      { name: 'b', side: 'responses', service: 'coordinator', steps: [] },
      { name: 'c', side: 'accept', responder: 'linux-1', steps: [] },
      { name: 'd', side: 'finish', responder: 'linux-1', steps: [] },
      { name: 'e', side: 'hello', accept: 'routed-accept', steps: [] },
      { name: 'f', side: 'requests', accept: 'routed-accept', steps: [] },
      { name: 'j', side: 'responses', roster: 'roster-3', steps: [] },
      { name: 'k', side: 'hello', service: 'gateway', steps: [] },
      { name: 'l', side: 'hello', service: 1, steps: [] },
      { name: 'm', side: 'finish', accept: ['routed-accept'], steps: [] },
    ];
    for (const vectorCase of refused) {
      expect(() => checkedService(vectorCase), vectorCase.name).toThrow(Error);
    }
    expect(checkedService({ name: 'g', side: 'requests', steps: [] })).toBe('coordinator');
    expect(checkedService({ name: 'n', side: 'requests', service: null, steps: [] })).toBe(
      'coordinator',
    );
    expect(
      checkedService({
        name: 'h',
        side: 'hello',
        responder: 'linux-1',
        service: 'model',
        steps: [],
      }),
    ).toBe('model');
    expect(
      checkedService({
        name: 'i',
        side: 'finish',
        accept: 'routed-accept',
        service: 'model',
        steps: [],
      }),
    ).toBe('model');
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
