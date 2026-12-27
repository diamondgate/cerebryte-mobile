// The responder's side of the session handshake, test-only, from the engine's docs/spec/session.md
// ("The hello", "The finish"), matching its SessionResponder and PendingSession: it checks the
// vectors' hellos and finishes, and answers the session client's tests as the coordinator would.
// It answers the one audience of its service: coordinator for the coordinator's own sessions, its
// own roster id for a routed service. The app is never a responder, so none of this is in the core.
import { equalBytes, toBase64, toHex } from '../src/bytes';
import type {
  CryptoProvider,
  DecapsulationKeyPair,
  HpkeRecipientContext,
  HpkeSenderContext,
} from '../src/crypto/provider';
import { contentHash, parseSignedObject } from '../src/protocol/signed-object';
import { MemoryReplayStore } from './signed-object.fixtures';
import { signSignedObject } from '../src/protocol/signed-object-signer';
import {
  type ReplayStore,
  type VerifierClock,
  wholeSeconds,
} from '../src/protocol/signed-object-verifier';
import {
  type CarrierAnswer,
  type ResponderHint,
  type SessionCarrier,
  RequestNotSent,
} from '../src/session/carrier';
import { ResponderSession } from '../src/session/channel';
import { type Frame, FrameRejection, openFrame, parseFrame } from '../src/session/frame';
import {
  asSessionRejection,
  decodeHandshakeBody,
  FINISH_BODY,
  HANDSHAKE_LIFETIME,
  HandshakeVerifier,
  HELLO_BODY,
  i2rInfo,
  r2iInfo,
  type ResponderService,
  serviceAudience,
  SessionRejection,
  sessionIdOf,
  transcriptHash,
} from '../src/session/handshake';
import type { SessionIdentity } from '../src/session/initiator';
import type { SessionRequest, SessionResponse } from '../src/session/message';
import type { SessionRosterSnapshot } from '../src/session/roster-port';

type Crypto = CryptoProvider<unknown, unknown>;

export interface ResponderOptions {
  readonly crypto: Crypto;
  readonly identity: SessionIdentity<unknown>;
  /** The service it answers, which sets the audience of the hellos and finishes it takes. */
  readonly service?: ResponderService;
  readonly roster: SessionRosterSnapshot;
  readonly clock: VerifierClock;
  readonly replayStore: ReplayStore;
}

/** Members the accept's body carries beside its three, for tests of the initiator's rule. */
export type AcceptExtras = Record<string, unknown>;

export class SessionResponder {
  readonly #options: ResponderOptions;
  /** Its service's audience, of the hellos it takes and of their finishes. */
  readonly #audience: string;
  readonly #verifier: HandshakeVerifier;

  constructor(options: ResponderOptions) {
    this.#options = options;
    this.#audience = serviceAudience(options.service ?? 'coordinator', options.identity.id);
    this.#verifier = new HandshakeVerifier(
      options.crypto,
      options.roster,
      options.clock,
      this.#audience,
      options.replayStore,
    );
  }

  /**
   * Checks `hello` in session.md's order: every signed-object check, replay included, under the
   * responder's roster to its service's audience; a roster identity's key alone; exactly its two
   * members; this responder; Ki. Records it, and only then makes Kr and signs the accept.
   */
  async accept(hello: Uint8Array, extras: AcceptExtras = {}): Promise<PendingSession> {
    const { crypto, identity } = this.#options;
    const checked = await this.#verifier.check(hello, 'session-hello', 'check');
    const { header, body } = checked.object;
    if (header.presenceSigner || header.signer.kind !== 'roster-key') {
      throw new SessionRejection('signers_not_authorized');
    }
    const initiator = header.signer.id;
    const fields = decodeHandshakeBody(body, HELLO_BODY);
    if (fields.responder !== identity.id) throw new SessionRejection('responder_mismatch');
    if ((await crypto.checkEncapsulationKey(fields.public_key)) !== true) {
      throw new SessionRejection('invalid_public_key');
    }
    try {
      await this.#verifier.verifier.commit(checked);
    } catch (error) {
      throw asSessionRejection(error);
    }

    return this.answer(
      { helloHash: await contentHash(crypto, checked.object), initiator, ki: fields.public_key },
      extras,
    );
  }

  /**
   * Makes Kr and signs the accept of a hello already checked and recorded; `extras` are further
   * members of its body, and override its own for tests of the initiator's checks.
   */
  async answer(
    hello: { helloHash: Uint8Array; initiator: string; ki: Uint8Array },
    extras: AcceptExtras = {},
  ): Promise<PendingSession> {
    const { crypto, roster } = this.#options;
    const { helloHash, initiator } = hello;
    let kr: DecapsulationKeyPair<unknown>;
    try {
      kr = await crypto.generateDecapsulationKey();
    } catch (cause) {
      throw new SessionRejection('key_generation_failed', { cause });
    }
    let sender;
    try {
      sender = await crypto.setupSender(hello.ki, await r2iInfo(crypto, helloHash, kr.publicKey));
    } catch (cause) {
      throw new SessionRejection('sealing_failed', { cause });
    }
    const accept = await sign(
      this.#options,
      'session-accept',
      initiator,
      jsonBody({
        hello_hash: toBase64(helloHash),
        public_key: toBase64(kr.publicKey),
        encapsulation: toBase64(sender.encapsulation),
        ...extras,
      }),
    );
    return new PendingSession({
      crypto,
      verifier: new HandshakeVerifier(crypto, roster, this.#options.clock, this.#audience),
      accept,
      sessionId: sessionIdOf(helloHash),
      initiator,
      kr,
      sender: sender.context,
      helloHash,
      acceptHash: await contentHash(crypto, parseSignedObject(accept)),
    });
  }
}

export interface PendingInit {
  readonly crypto: Crypto;
  /** Checks the finish under the roster the hello was checked under, to the hello's audience. */
  readonly verifier: HandshakeVerifier;
  readonly accept: Uint8Array;
  readonly sessionId: Uint8Array;
  readonly initiator: string;
  readonly kr: DecapsulationKeyPair<unknown>;
  readonly sender: HpkeSenderContext;
  readonly helloHash: Uint8Array;
  readonly acceptHash: Uint8Array;
}

/**
 * A session the responder accepted and the initiator has yet to finish. It takes one frame, the
 * first, whether that opens the session or is refused; Kr is released either way.
 */
export class PendingSession {
  readonly accept: Uint8Array;
  readonly sessionId: Uint8Array;
  readonly initiator: string;
  #state: PendingInit | null;

  constructor(init: PendingInit) {
    this.accept = init.accept;
    this.sessionId = init.sessionId;
    this.initiator = init.initiator;
    this.#state = init;
  }

  /** Opens the finish frame with Kr and checks the finish, in session.md's order. */
  async finish(data: Uint8Array): Promise<ResponderSession> {
    const state = this.#state;
    if (!state) throw new SessionRejection('pending_ended');
    this.#state = null;
    try {
      return await this.#finish(state, data);
    } catch (error) {
      await state.sender.release();
      throw error;
    } finally {
      await state.crypto.releaseDecapsulationKey(state.kr.privateKey);
    }
  }

  async #finish(state: PendingInit, data: Uint8Array): Promise<ResponderSession> {
    const { crypto } = state;
    const frame = frameOf(() => parseFrame(data));
    if (!equalBytes(frame.header.sessionId, this.sessionId)) throw frameRejection('wrong_session');
    const { encapsulation } = frame;
    if (frame.header.type !== 'finish' || !encapsulation) {
      throw frameRejection('unexpected_frame_type');
    }
    if (frame.header.counter !== 0) throw frameRejection('counter_out_of_order');
    let recipient: HpkeRecipientContext;
    try {
      recipient = await crypto.setupRecipient(
        state.kr.privateKey,
        encapsulation,
        i2rInfo(state.helloHash, state.acceptHash),
      );
    } catch (cause) {
      throw new SessionRejection('invalid_encapsulation', { cause });
    }
    try {
      return await this.#check(state, frame, encapsulation, recipient);
    } catch (error) {
      await recipient.release();
      throw error;
    }
  }

  async #check(
    state: PendingInit,
    frame: Frame,
    encapsulation: Uint8Array,
    recipient: HpkeRecipientContext,
  ): Promise<ResponderSession> {
    const { crypto } = state;
    const payload = await openFinish(recipient, frame);
    const checked = await state.verifier.check(payload, 'session-finish', 'skip');
    const { header, body } = checked.object;
    if (header.presenceSigner) throw new SessionRejection('signers_not_authorized');
    if (header.signer.kind !== 'roster-key' || header.signer.id !== this.initiator) {
      throw new SessionRejection('initiator_mismatch');
    }
    const fields = decodeHandshakeBody(body, FINISH_BODY);
    const expected = await transcriptHash(crypto, state.helloHash, state.acceptHash, encapsulation);
    if (!equalBytes(fields.transcript_hash, expected)) {
      throw new SessionRejection('transcript_mismatch');
    }
    return new ResponderSession({
      sessionId: this.sessionId,
      sender: state.sender,
      recipient,
      sent: 0,
      received: 1,
    });
  }
}

const frameRejection = (reason: FrameRejection['reason']) => new SessionRejection(reason);

function frameOf(parse: () => Frame): Frame {
  try {
    return parse();
  } catch (error) {
    if (error instanceof FrameRejection) throw new SessionRejection(error.reason, { cause: error });
    throw error;
  }
}

async function openFinish(recipient: HpkeRecipientContext, frame: Frame): Promise<Uint8Array> {
  try {
    return await openFrame(recipient, frame);
  } catch (error) {
    const reason = error instanceof FrameRejection ? error.reason : 'frame_unseal_failed';
    throw new SessionRejection(reason, { cause: error });
  }
}

/** ASCII JSON of the members, as every value here is. */
function jsonBody(members: Record<string, unknown>): Uint8Array {
  return Uint8Array.from(JSON.stringify(members), (c) => c.charCodeAt(0));
}

async function sign(
  options: ResponderOptions,
  objectType: 'session-accept',
  audience: string,
  body: Uint8Array,
): Promise<Uint8Array> {
  const { crypto, identity, roster, clock } = options;
  const issuedAt = wholeSeconds(clock.now());
  try {
    return await signSignedObject(
      crypto,
      {
        objectType,
        fleetId: roster.fleetId,
        issuedAt,
        expiresAt: issuedAt + HANDSHAKE_LIFETIME,
        epoch: roster.epoch,
        rosterVersion: roster.signers.rosterVersion,
        signer: { kind: 'roster-key', id: identity.id },
        presenceSigner: null,
        audience,
      },
      body,
      { identity: identity.key },
    );
  } catch (cause) {
    throw new SessionRejection('signing_failed', { cause });
  }
}

/** What the fake coordinator does with one call, in place of answering it. */
export type Fault =
  /** Fails before anything left: RequestNotSent, and the coordinator sees nothing. */
  | { readonly kind: 'unsent' }
  /** Carries the call out, then loses the answer: a network failure on the way back. */
  | { readonly kind: 'lost' }
  /** Refuses the call, carrying nothing out. */
  | { readonly kind: 'refuse'; readonly status: number; readonly reason: string }
  /** Carries a request out and answers with no frame, a 204. */
  | { readonly kind: 'no_frame' }
  /** Answers a request with the coordinator's close, without carrying it out. */
  | { readonly kind: 'close' }
  /** Carries a request out and answers a frame that does not open. */
  | { readonly kind: 'garble' }
  /** Waits for `until` before carrying the call out. */
  | { readonly kind: 'delay'; readonly until: Promise<void> };

/** The calls a fault can be queued for. */
export type Call = 'responder' | 'hello' | 'finish' | 'request' | 'close';

export interface CoordinatorOptions extends Omit<ResponderOptions, 'replayStore'> {
  /** Answers each request it opens; by default, 200 with the request's path as the body. */
  readonly handle?: (request: SessionRequest) => SessionResponse;
  /** Further members of each accept's body, such as max_age_seconds. */
  readonly acceptExtras?: AcceptExtras;
}

const problem = (status: number, reason: string): CarrierAnswer<never> => ({
  kind: 'refused',
  problem: { status, reason },
});

/**
 * The coordinator's session operations in memory, over the test responder, as a SessionCarrier
 * for the session client's tests. It records every call that reached it, and refuses a request
 * for a session already holding one unanswered (property 8). Faults are queued per call.
 */
export class FakeCoordinator implements SessionCarrier {
  /** Every call that reached the coordinator, in order. */
  readonly calls: Call[] = [];
  /** The paths of the requests it opened, in order. */
  readonly requests: string[] = [];
  /** The most unanswered requests any one session held at once. */
  mostInFlight = 0;
  /** The responder the hint names. */
  hint = 'coordinator-1';
  #responder: SessionResponder;
  readonly #options: CoordinatorOptions;
  readonly #faults = new Map<Call, Fault[]>();
  readonly #pending = new Map<string, PendingSession>();
  readonly #sessions = new Map<string, ResponderSession>();
  readonly #inFlight = new Map<string, number>();

  constructor(options: CoordinatorOptions) {
    this.#options = options;
    this.#responder = this.#responderUnder(options.roster);
  }

  /** Answers from now on under `roster`, as a coordinator that adopted it. */
  adopt(roster: SessionRosterSnapshot): void {
    this.#responder = this.#responderUnder(roster);
  }

  /** Queues `fault` for the next `call`. */
  fault(call: Call, fault: Fault): void {
    const queue = this.#faults.get(call) ?? [];
    queue.push(fault);
    this.#faults.set(call, queue);
  }

  /** Forgets every session, as a restart does. */
  restart(): void {
    this.#pending.clear();
    this.#sessions.clear();
  }

  /** The sessions it holds open. */
  get openSessions(): number {
    return this.#sessions.size;
  }

  async responder(): Promise<CarrierAnswer<ResponderHint>> {
    return this.#call<ResponderHint>('responder', async () => ({
      kind: 'answer',
      value: { id: this.hint },
    }));
  }

  async open(hello: Uint8Array): Promise<CarrierAnswer<Uint8Array>> {
    return this.#call<Uint8Array>('hello', async () => {
      let pending: PendingSession;
      try {
        pending = await this.#responder.accept(hello, this.#options.acceptExtras);
      } catch (error) {
        if (error instanceof SessionRejection) return problem(400, error.reason);
        throw error;
      }
      this.#pending.set(toHex(pending.sessionId), pending);
      return { kind: 'answer', value: pending.accept };
    });
  }

  async exchange(frame: Uint8Array): Promise<CarrierAnswer<Uint8Array | null>> {
    const { header } = parseFrame(frame);
    const id = toHex(header.sessionId);
    const call: Call =
      header.type === 'finish' ? 'finish' : header.type === 'close' ? 'close' : 'request';
    return this.#call<Uint8Array | null>(call, async (garble) => {
      if (header.type === 'finish') {
        const pending = this.#pending.get(id);
        if (!pending) return problem(401, 'session_unknown');
        this.#pending.delete(id);
        try {
          this.#sessions.set(id, await pending.finish(frame));
        } catch (error) {
          if (error instanceof SessionRejection) return problem(400, error.reason);
          throw error;
        }
        return { kind: 'answer', value: null };
      }
      const session = this.#sessions.get(id);
      if (!session) return problem(401, 'session_unknown');
      const inFlight = (this.#inFlight.get(id) ?? 0) + 1;
      this.#inFlight.set(id, inFlight);
      this.mostInFlight = Math.max(this.mostInFlight, inFlight);
      try {
        if (inFlight > 1) return problem(409, 'frame_refused');
        let event;
        try {
          event = await session.open(frame);
        } catch {
          this.#sessions.delete(id);
          return problem(400, 'frame_rejected');
        }
        if (event.kind === 'closed') {
          this.#sessions.delete(id);
          return { kind: 'answer', value: null };
        }
        this.requests.push(event.request.path);
        const handle = this.#options.handle ?? echo;
        const answer = await session.seal(handle(event.request));
        if (garble) answer.set([(answer.at(-1) ?? 0) ^ 1], answer.length - 1);
        return { kind: 'answer', value: answer };
      } finally {
        this.#inFlight.set(id, inFlight - 1);
      }
    });
  }

  /** Runs `carry` for `call` under its next fault, if any. */
  async #call<T>(
    call: Call,
    carry: (garble: boolean) => Promise<CarrierAnswer<T>>,
  ): Promise<CarrierAnswer<T>> {
    const fault = this.#faults.get(call)?.shift();
    if (fault?.kind === 'unsent') throw new RequestNotSent({ cause: new Error('refused') });
    this.calls.push(call);
    switch (fault?.kind) {
      case 'refuse':
        return problem(fault.status, fault.reason);
      case 'close':
        return this.#closeInstead(call);
      case 'delay':
        await fault.until;
        break;
    }
    const answer = await carry(fault?.kind === 'garble');
    if (fault?.kind === 'lost') throw new Error('connection reset');
    // A 204 is only ever an exchange's answer.
    if (fault?.kind === 'no_frame') return { kind: 'answer', value: null } as CarrierAnswer<T>;
    return answer;
  }

  /** The coordinator's close of the one session it holds, in place of an answer. */
  async #closeInstead<T>(call: Call): Promise<CarrierAnswer<T>> {
    const [entry] = this.#sessions;
    if (call !== 'request' || !entry) throw new Error('fake coordinator: nothing to close');
    const [id, session] = entry;
    this.#sessions.delete(id);
    const close = await session.close();
    return { kind: 'answer', value: close as T };
  }

  #responderUnder(roster: SessionRosterSnapshot): SessionResponder {
    const { crypto, identity, clock } = this.#options;
    return new SessionResponder({
      crypto,
      identity,
      roster,
      clock,
      replayStore: new MemoryReplayStore(),
    });
  }
}

function echo(request: SessionRequest): SessionResponse {
  return {
    status: 200,
    contentType: 'text/plain',
    body: Uint8Array.from(request.path, (character) => character.charCodeAt(0)),
  };
}
