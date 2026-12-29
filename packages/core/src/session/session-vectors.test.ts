import { beforeAll, describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/session.json' with { type: 'json' };
import { concatBytes, equalBytes, fromBase64Strict, fromHex, Reader, toHex } from '../bytes';
import type { HpkeRecipientContext, HpkeSenderContext } from '../crypto/provider';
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
import { encodeFrame, encodeFrameHeader, FrameRejection, openFrame, parseFrame } from './frame';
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
  /** What a requests or responses step's frame seals, read only through frameMembers(). */
  plaintext_sha256?: unknown;
  opens_as?: unknown;
  ciphertext_sha256?: unknown;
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

/** A frame's type by its name, which its header's byte 2 holds (the engine's session.md, "Frames"). */
const FRAME_TYPE_BYTES: ReadonlyMap<string, number> = new Map([
  ['finish', 1],
  ['request', 2],
  ['response', 3],
  ['close', 4],
]);
const FRAME_MEMBERS = ['plaintext_sha256', 'opens_as', 'ciphertext_sha256'] as const;
type FrameMember = (typeof FRAME_MEMBERS)[number];
const SHA256_HEX = /^[0-9a-f]{64}$/;

/** What a step of a requests or responses case pins of its frame. */
interface FrameMembers {
  /** The SHA-256 of the padded plaintext the frame opens to, as given or as `opensAs`. */
  readonly plaintext_sha256: string | undefined;
  /** The one other type the frame opens as with it in its header, when it does not open as given. */
  readonly opens_as: string | undefined;
  /** The SHA-256 of the frame's ciphertext, when that is fixed rather than sealed. */
  readonly ciphertext_sha256: string | undefined;
}

/**
 * A step's frame members as the engine reads them: each a string or absent, null being absent, and
 * only on a step of a requests or responses case. A digest other than 64 lowercase hex digits, or
 * an opens_as that names no frame type, is refused too: the engine's second decoder compares each
 * with what it computes, which none of those could equal.
 */
function frameMembers(vectorCase: Case, step: Step): FrameMembers {
  const what = `${vectorCase.name} ${step.object}`;
  const read = (member: FrameMember) => {
    const value = step[member];
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'string') throw new Error(`${what}: ${member} is no string`);
    return value;
  };
  const members = {
    plaintext_sha256: read('plaintext_sha256'),
    opens_as: read('opens_as'),
    ciphertext_sha256: read('ciphertext_sha256'),
  };
  const held = FRAME_MEMBERS.filter((member) => members[member] !== undefined);
  if (held.length > 0 && vectorCase.side !== 'requests' && vectorCase.side !== 'responses') {
    throw new Error(`${what}: a ${vectorCase.side} step holds ${held.join(', ')}`);
  }
  for (const member of ['plaintext_sha256', 'ciphertext_sha256'] as const) {
    const digest = members[member];
    if (digest !== undefined && !SHA256_HEX.test(digest)) {
      throw new Error(`${what}: ${member} is no SHA-256 in hex`);
    }
  }
  if (members.opens_as !== undefined && !FRAME_TYPE_BYTES.has(members.opens_as)) {
    throw new Error(`${what}: opens_as names no frame type`);
  }
  return members;
}

/**
 * A frame as the engine's second decoder reads it, or null: version 1, then the type, session id
 * and counter, an encapsulation on a type-1 frame, the ciphertext, and nothing after. Nothing else
 * is checked, so a frame the session refuses unopened, such as one of no whole buckets, is read.
 */
interface RawFrame {
  readonly header: Uint8Array;
  readonly type: number;
  readonly sessionId: Uint8Array;
  readonly counter: number;
  readonly ciphertext: Uint8Array;
}
function rawFrame(data: Uint8Array): RawFrame | null {
  const reader = new Reader(data, () => new FrameRejection('malformed_frame'));
  try {
    if (reader.u16() !== 1) return null;
    const type = reader.u8();
    const sessionId = reader.bytes(16);
    const counter = reader.u32();
    const header = new Uint8Array(data.subarray(0, reader.offset));
    if (type === 1) reader.long();
    const ciphertext = reader.long();
    return reader.atEnd ? { header, type, sessionId, counter, ciphertext } : null;
  } catch (error) {
    if (error instanceof FrameRejection) return null;
    throw error;
  }
}

/**
 * One direction of the handshake's session, as the engine's second decoder opens it: its context,
 * set up afresh on each call, and its frames in order from counter 0, which move it on. i2r opens
 * the finish, then the requests case's frames; r2i the responses case's. Only the counters of the
 * base case's frames have a context, as in the engine.
 */
interface Direction {
  readonly setUp: () => Promise<HpkeRecipientContext>;
  readonly frames: readonly RawFrame[];
  readonly counters: ReadonlySet<number>;
}

/** The frames of the base case `name`, each checked for the session and its counter from `first`. */
function baseFrames(name: string, first: number): RawFrame[] {
  const base = cases.find((c) => c.name === name);
  if (!base) throw new Error(`no case ${name}`);
  return base.steps.map((step, index) => {
    const frame = rawFrame(object(step.object));
    if (!frame || !equalBytes(frame.sessionId, SESSION) || frame.counter !== first + index) {
      throw new Error(`${name} ${step.object}: header`);
    }
    return frame;
  });
}

async function i2rDirection(): Promise<Direction> {
  const finish = parseFrame(object(handshake.finish));
  if (!finish.encapsulation) throw new Error('the finish has no encapsulation');
  const { encapsulation } = finish;
  const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.kr_seed));
  const requests = baseFrames('requests', 1);
  const finishFrame = rawFrame(object(handshake.finish));
  if (!finishFrame) throw new Error('the finish does not read');
  return {
    setUp: () =>
      vectorProvider.setupRecipient(privateKey, encapsulation, fromHex(handshake.i2r_info)),
    frames: [finishFrame, ...requests],
    counters: new Set(requests.map((frame) => frame.counter)),
  };
}

async function r2iDirection(): Promise<Direction> {
  const accept = parseSignedObject(object(handshake.accept));
  const body: { encapsulation: string } = JSON.parse(String.fromCharCode(...accept.body));
  const encapsulation = fromBase64Strict(body.encapsulation);
  if (!encapsulation) throw new Error('the accept has no encapsulation');
  const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(vector.ki_seed));
  const responses = baseFrames('responses', 0);
  return {
    setUp: () =>
      vectorProvider.setupRecipient(privateKey, encapsulation, fromHex(handshake.r2i_info)),
    frames: responses,
    counters: new Set(responses.map((frame) => frame.counter)),
  };
}

/**
 * The plaintext, padding included, of `frame` opened with `type` in its header's byte 2, in its
 * direction's context as it is before the frame's counter; null when it does not open there, or
 * the frame is of another session or a counter with no context.
 */
async function openedAs(direction: Direction, frame: RawFrame, type: number) {
  if (!equalBytes(frame.sessionId, SESSION) || !direction.counters.has(frame.counter)) return null;
  const context = await direction.setUp();
  try {
    for (const earlier of direction.frames.slice(0, frame.counter)) {
      if (!(await context.open(earlier.header, earlier.ciphertext))) {
        throw new Error(`frame ${frame.counter}: an earlier frame does not open`);
      }
    }
    const header = new Uint8Array(frame.header);
    header[2] = type;
    return await context.open(header, frame.ciphertext);
  } finally {
    await context.release();
  }
}

/** What a frame gives the engine's second decoder in a direction: the members its step must hold. */
interface Sealed {
  readonly plaintext_sha256: string | undefined;
  readonly opens_as: string | undefined;
}

/** Each direction, by whether the initiator sent it, and what each frame gives there, by name. */
const directions = new Map<boolean, Promise<Direction>>();
const sealedFrames = new Map<string, Promise<Sealed>>();

/**
 * What a frame of type byte `own` gives, `open` opening it with a type byte in its header: as
 * given, or else with each other type, its plaintext's digest and, when exactly one other type
 * opens it, that type. A frame that opens neither way, or under two other types, gives neither.
 */
async function sealedBy(
  own: number,
  open: (type: number) => Promise<Uint8Array | null>,
): Promise<Sealed> {
  let opens_as: string | undefined;
  let plaintext = await open(own);
  if (!plaintext) {
    const retyped: [string, Uint8Array][] = [];
    for (const [type, byte] of FRAME_TYPE_BYTES) {
      if (byte === own) continue;
      const opened = await open(byte);
      if (opened) retyped.push([type, opened]);
    }
    const [only] = retyped;
    if (only && retyped.length === 1) [opens_as, plaintext] = only;
  }
  return {
    plaintext_sha256: plaintext ? toHex(await vectorProvider.sha256(plaintext)) : undefined,
    opens_as,
  };
}

/** What the frame `name` gives in the direction the initiator sends, or the responder. */
async function sealedIn(byInitiator: boolean, name: string): Promise<Sealed> {
  const pending = directions.get(byInitiator) ?? (byInitiator ? i2rDirection() : r2iDirection());
  directions.set(byInitiator, pending);
  const direction = await pending;
  const frame = rawFrame(object(name));
  if (!frame) return { plaintext_sha256: undefined, opens_as: undefined };
  return sealedBy(frame.type, (type) => openedAs(direction, frame, type));
}

/**
 * Checks each step's frame members as the engine's second decoder does, refusing any the reader
 * refuses: a step of a requests or responses case must hold the plaintext digest and opens_as its
 * frame gives in that side's context, none when it gives none, and a pinned ciphertext digest must
 * be the frame's. What fails, as "case object: member".
 *
 * Only the cases, their steps and the object names those steps give come from `vectorCases`. The
 * frames' bytes come from the file's objects, and each direction's contexts from the file's
 * handshake and its own requests and responses cases, so a copy that changes those is not read.
 */
async function frameMismatches(vectorCases: readonly Case[]): Promise<string[]> {
  const found: string[] = [];
  for (const vectorCase of vectorCases) {
    const { side } = vectorCase;
    for (const step of vectorCase.steps) {
      const members = frameMembers(vectorCase, step);
      if (side !== 'requests' && side !== 'responses') continue;
      const key = `${side} ${step.object}`;
      const pending = sealedFrames.get(key) ?? sealedIn(side === 'requests', step.object);
      sealedFrames.set(key, pending);
      const sealed = await pending;
      const what = `${vectorCase.name} ${step.object}`;
      if (sealed.opens_as !== members.opens_as) found.push(`${what}: opens_as`);
      if (sealed.plaintext_sha256 !== members.plaintext_sha256) {
        found.push(`${what}: plaintext_sha256`);
      }
      if (members.ciphertext_sha256 === undefined) continue;
      const frame = rawFrame(object(step.object));
      const digest = frame && toHex(await vectorProvider.sha256(frame.ciphertext));
      if (digest !== members.ciphertext_sha256) found.push(`${what}: ciphertext_sha256`);
    }
  }
  return found;
}

describe('session vectors, what each frame seals', () => {
  it("opens each requests and responses frame as its step pins it, as the engine's second decoder", async () => {
    expect(await frameMismatches(cases)).toEqual([]);
    const held = (member: FrameMember) =>
      cases
        .flatMap((c) => c.steps.map((step) => frameMembers(c, step)[member]))
        .filter((value) => value !== undefined).length;
    expect(held('plaintext_sha256')).toBe(53);
    expect(held('opens_as')).toBe(1);
    expect(held('ciphertext_sha256')).toBe(1);
  });

  /** `digest` with its last hex digit changed. */
  const otherLastDigit = (digest: unknown) =>
    String(digest).replace(/.$/, (last) => (last === '0' ? '1' : '0'));

  /** The file's cases with `change` made to a copy of the first step of the case `name`. */
  function changed(name: string, change: (step: Step) => void): Case[] {
    const copy: Case[] = JSON.parse(JSON.stringify(cases));
    const step = copy.find((c) => c.name === name)?.steps[0];
    if (!step) throw new Error(`no case ${name}`);
    change(step);
    return copy;
  }

  it.each([
    [
      'a plaintext digest changed',
      'requests',
      (step: Step) => {
        step.plaintext_sha256 = otherLastDigit(step.plaintext_sha256);
      },
      ['requests request-1: plaintext_sha256'],
    ],
    [
      'a plaintext digest dropped',
      'response-padding-not-zero',
      (step: Step) => {
        delete step.plaintext_sha256;
      },
      ['response-padding-not-zero response-padding-not-zero: plaintext_sha256'],
    ],
    [
      'a plaintext digest on a frame that does not open',
      'request-flipped',
      (step: Step) => {
        step.plaintext_sha256 = '00'.repeat(32);
      },
      ['request-flipped request-flipped: plaintext_sha256'],
    ],
    [
      'opens_as changed',
      'request-retyped-as-close',
      (step: Step) => {
        step.opens_as = 'response';
      },
      ['request-retyped-as-close request-retyped-as-close: opens_as'],
    ],
    [
      'opens_as dropped',
      'request-retyped-as-close',
      (step: Step) => {
        step.opens_as = null;
      },
      ['request-retyped-as-close request-retyped-as-close: opens_as'],
    ],
    [
      "opens_as naming the frame's own type",
      'request-retyped-as-close',
      (step: Step) => {
        step.opens_as = 'close';
      },
      ['request-retyped-as-close request-retyped-as-close: opens_as'],
    ],
    [
      'a ciphertext digest changed',
      'close-forged',
      (step: Step) => {
        step.ciphertext_sha256 = otherLastDigit(step.ciphertext_sha256);
      },
      ['close-forged close-forged: ciphertext_sha256'],
    ],
    [
      "response-status-99 given response-status-600's frame",
      'response-status-99',
      (step: Step) => {
        step.object = 'response-status-600';
      },
      ['response-status-99 response-status-600: plaintext_sha256'],
    ],
    [
      "request-truncated given request-not-whole-buckets's frame",
      'request-truncated',
      (step: Step) => {
        step.object = 'request-not-whole-buckets';
      },
      ['request-truncated request-not-whole-buckets: plaintext_sha256'],
    ],
    [
      "request-method-lowercase given request-path-with-space's frame",
      'request-method-lowercase',
      (step: Step) => {
        step.object = 'request-path-with-space';
      },
      ['request-method-lowercase request-path-with-space: plaintext_sha256'],
    ],
    [
      "request-path-with-space given request-method-lowercase's frame",
      'request-path-with-space',
      (step: Step) => {
        step.object = 'request-method-lowercase';
      },
      ['request-path-with-space request-method-lowercase: plaintext_sha256'],
    ],
    [
      "request-not-whole-buckets given request-truncated's frame",
      'request-not-whole-buckets',
      (step: Step) => {
        step.object = 'request-truncated';
      },
      ['request-not-whole-buckets request-truncated: plaintext_sha256'],
    ],
    [
      "close-forged given request-retyped-as-close's frame",
      'close-forged',
      (step: Step) => {
        step.object = 'request-retyped-as-close';
      },
      [
        'close-forged request-retyped-as-close: opens_as',
        'close-forged request-retyped-as-close: plaintext_sha256',
        'close-forged request-retyped-as-close: ciphertext_sha256',
      ],
    ],
    [
      "request-retyped-as-close given close-forged's frame",
      'request-retyped-as-close',
      (step: Step) => {
        step.object = 'close-forged';
      },
      [
        'request-retyped-as-close close-forged: opens_as',
        'request-retyped-as-close close-forged: plaintext_sha256',
      ],
    ],
  ] as const)('fails a step with %s', async (_, name, change, mismatches) => {
    expect(await frameMismatches(changed(name, change))).toEqual(mismatches);
  });

  it('reads no frame with bytes after its ciphertext', () => {
    const frame = object('request-1');
    expect(rawFrame(frame)).not.toBeNull();
    expect(rawFrame(concatBytes(frame, Uint8Array.of(0)))).toBeNull();
  });

  /**
   * A frame of `sessionId` and `counter`, sealed first in a throwaway context, and that context's
   * direction, in which `counters` have a context and no frame comes before.
   */
  async function throwawayFrame(sessionId: Uint8Array, counter: number, counters: number[]) {
    const { privateKey, publicKey } = await vectorProvider.generateDecapsulationKey();
    const info = ascii('throwaway');
    const { encapsulation, context } = await vectorProvider.setupSender(publicKey, info);
    const header = { type: 'request', sessionId, counter } as const;
    const ciphertext = await context.seal(encodeFrameHeader(header), new Uint8Array(1024));
    await context.release();
    const frame = rawFrame(encodeFrame({ header, encapsulation: null, ciphertext }));
    if (!frame) throw new Error('the throwaway frame does not read');
    const direction: Direction = {
      setUp: () => vectorProvider.setupRecipient(privateKey, encapsulation, info),
      frames: [],
      counters: new Set(counters),
    };
    return { direction, frame };
  }

  it('opens no frame of another session, or at a counter with no context, though it would open', async () => {
    const opens = await throwawayFrame(SESSION, 0, [0]);
    expect(await openedAs(opens.direction, opens.frame, 2)).toHaveLength(1024);
    const otherSession = await throwawayFrame(new Uint8Array(16), 0, [0]);
    expect(await openedAs(otherSession.direction, otherSession.frame, 2)).toBeNull();
    const noContext = await throwawayFrame(SESSION, 5, [0]);
    expect(await openedAs(noContext.direction, noContext.frame, 2)).toBeNull();
  });

  it('gives opens_as only when exactly one other type opens the frame', async () => {
    const plaintext = Uint8Array.of(7);
    const digest = toHex(await vectorProvider.sha256(plaintext));
    const opening =
      (...types: number[]) =>
      async (type: number) =>
        types.includes(type) ? plaintext : null;
    expect(await sealedBy(4, opening(4, 2))).toEqual({
      plaintext_sha256: digest,
      opens_as: undefined,
    });
    expect(await sealedBy(4, opening(2))).toEqual({
      plaintext_sha256: digest,
      opens_as: 'request',
    });
    expect(await sealedBy(4, opening(2, 3))).toEqual({
      plaintext_sha256: undefined,
      opens_as: undefined,
    });
    expect(await sealedBy(4, opening())).toEqual({
      plaintext_sha256: undefined,
      opens_as: undefined,
    });
  });

  it("refuses frame members as the engine's reader does", () => {
    const step = (members: Record<string, unknown>): Step => ({
      object: 'request-1',
      expect: 'opened',
      ...members,
    });
    const on = (side: string, members: Record<string, unknown>) => () =>
      frameMembers({ name: 'a', side, steps: [] }, step(members));
    const digest = 'ab'.repeat(32);
    for (const side of ['hello', 'accept', 'finish']) {
      expect(on(side, {})()).toEqual({
        plaintext_sha256: undefined,
        opens_as: undefined,
        ciphertext_sha256: undefined,
      });
      expect(on(side, { plaintext_sha256: digest })).toThrow(`holds plaintext_sha256`);
      expect(on(side, { opens_as: 'request' })).toThrow(`holds opens_as`);
      expect(on(side, { ciphertext_sha256: digest })).toThrow(`holds ciphertext_sha256`);
    }
    for (const member of FRAME_MEMBERS) {
      for (const value of [1, true, [digest], { value: digest }]) {
        expect(on('requests', { [member]: value })).toThrow(`${member} is no string`);
      }
      expect(on('responses', { [member]: null })()[member]).toBeUndefined();
    }
    for (const member of ['plaintext_sha256', 'ciphertext_sha256']) {
      for (const value of [
        '',
        digest.slice(1),
        `${digest}0`,
        digest.toUpperCase(),
        `${digest.slice(2)}zz`,
      ]) {
        expect(on('requests', { [member]: value })).toThrow(`${member} is no SHA-256 in hex`);
      }
    }
    for (const value of ['', 'Request', 'hello', 'toString', '__proto__', '2']) {
      expect(on('requests', { opens_as: value })).toThrow('opens_as names no frame type');
    }
    expect(
      on('responses', {
        plaintext_sha256: digest,
        opens_as: 'finish',
        ciphertext_sha256: digest,
      })(),
    ).toEqual({ plaintext_sha256: digest, opens_as: 'finish', ciphertext_sha256: digest });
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
