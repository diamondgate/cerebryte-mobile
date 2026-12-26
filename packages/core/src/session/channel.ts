// An open session's two HPKE contexts, counters, turns and ending, from the engine's
// docs/spec/session.md ("Frames", "Turns", "Ending"), matching its SessionChannel,
// InitiatorSession and ResponderSession. A frame refused before it opens changes nothing, since
// anyone who has seen the session id can send one; a frame that opens can be only the peer's, and
// one that then breaks the rules ends the session. Every seal, open and close runs alone under the
// channel's mutex, provider calls included, so concurrent calls take effect one at a time in the
// order they are made.
import { copyBytes, equalBytes } from '../bytes';
import type { HpkeRecipientContext, HpkeSenderContext } from '../crypto/provider';
import {
  type FrameRejectionReason,
  type FrameType,
  type Frame,
  FrameRejection,
  MAX_PAYLOAD,
  openFrame,
  parseFrame,
  SESSION_ID_LENGTH,
  sealFrame,
} from './frame';
import {
  type SessionRequest,
  type SessionResponse,
  decodeSessionRequest,
  decodeSessionResponse,
  encodeSessionRequest,
  encodeSessionResponse,
} from './message';

/** How a session ended; stable, and used as log and metric labels. */
export const sessionEnds = [
  /** A close frame of the peer's opened. */
  'peer_closed',
  /** This side sealed a close, or its provider failed while sealing. */
  'closed',
  /** A frame opened and then broke the rules of its padding or its message. */
  'frame_rejected',
  /** 2^32 frames were sealed or opened in one direction. */
  'frame_limit',
] as const;

export type SessionEnd = (typeof sessionEnds)[number];

/** Why a frame was not sealed or opened. */
export type SessionFrameFailure =
  /** Refused: before it opened, changing nothing; after, as invalid_padding or invalid_message, ending the session. */
  | { readonly kind: 'rejected'; readonly reason: FrameRejectionReason }
  /** The session has ended; nothing more is sealed or opened. */
  | { readonly kind: 'ended'; readonly end: SessionEnd }
  /** Not this side's turn: a request is in flight, or none waits for its response. Nothing changed. */
  | { readonly kind: 'out_of_turn' }
  /** The message does not fit a frame. Nothing changed. */
  | { readonly kind: 'message_too_large' }
  /** The message breaks a rule of its encoding. Nothing changed. */
  | { readonly kind: 'invalid_message' };

export class SessionFrameError extends Error {
  readonly failure: SessionFrameFailure;

  constructor(failure: SessionFrameFailure, options?: ErrorOptions) {
    const detail =
      failure.kind === 'rejected'
        ? `: ${failure.reason}`
        : failure.kind === 'ended'
          ? `: ${failure.end}`
          : '';
    super(`session frame: ${failure.kind}${detail}`, options);
    this.name = 'SessionFrameError';
    this.failure = failure;
  }
}

/** What an initiator's opened frame held. */
export type InitiatorEvent =
  | { readonly kind: 'response'; readonly response: SessionResponse }
  /** The responder closed the session. */
  | { readonly kind: 'closed' };

/** What a responder's opened frame held. */
export type ResponderEvent =
  | { readonly kind: 'request'; readonly request: SessionRequest }
  /** The initiator closed the session. */
  | { readonly kind: 'closed' };

/** A session's contexts and counters once its handshake is done. */
export interface SessionChannelInit {
  /** 16 bytes: the first 16 of the hello's content hash. */
  readonly sessionId: Uint8Array;
  /** This side's sending context. */
  readonly sender: HpkeSenderContext;
  /** The peer's direction's context. */
  readonly recipient: HpkeRecipientContext;
  /** The counter of the next frame sealed: 1 for an initiator, whose finish was frame 0. */
  readonly sent: number;
  /** The counter of the next frame opened: 1 for a responder, which opened the finish. */
  readonly received: number;
}

/** Frames each direction carries at most. */
export const FRAME_LIMIT = 2 ** 32;

type Role = 'initiator' | 'responder';
const CLOSED = Symbol('closed');

/** Runs tasks one at a time, in the order they are given. */
class Mutex {
  #tail: Promise<unknown> = Promise.resolve();

  run<T>(task: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(task);
    this.#tail = result.catch(() => undefined);
    return result;
  }
}

/**
 * One side of an open session. The initiator seals requests and opens responses; the responder
 * opens requests and seals responses; either seals or opens a close. One exchange is in flight at a
 * time ("Turns").
 */
class SessionChannel {
  readonly sessionId: Uint8Array;
  readonly #role: Role;
  readonly #sender: HpkeSenderContext;
  readonly #recipient: HpkeRecipientContext;
  readonly #mutex = new Mutex();
  #sent: number;
  #received: number;
  /** True while a request waits for its response. */
  #exchanging = false;
  #end: SessionEnd | null = null;

  constructor(role: Role, init: SessionChannelInit) {
    const sessionId = copyBytes(init.sessionId, 'session: session id');
    if (sessionId.length !== SESSION_ID_LENGTH) {
      throw new RangeError('session: session id is not 16 bytes');
    }
    if (typeof init.sender !== 'object' || init.sender === null) {
      throw new TypeError('session: sender is not a context');
    }
    if (typeof init.recipient !== 'object' || init.recipient === null) {
      throw new TypeError('session: recipient is not a context');
    }
    this.sessionId = sessionId;
    this.#role = role;
    this.#sender = init.sender;
    this.#recipient = init.recipient;
    this.#sent = counter(init.sent, 'sent');
    this.#received = counter(init.received, 'received');
  }

  /** Null while the session is open. */
  get end(): SessionEnd | null {
    return this.#end;
  }

  /** The frame sealing an encoded message of this side's turn. */
  seal(payload: Uint8Array): Promise<Uint8Array> {
    return this.#mutex.run(async () => {
      if (this.#end) throw ended(this.#end);
      // The initiator seals while idle, the responder while answering.
      if (this.#exchanging !== (this.#role === 'responder')) {
        throw new SessionFrameError({ kind: 'out_of_turn' });
      }
      const frame = await this.#seal(this.#role === 'initiator' ? 'request' : 'response', payload);
      this.#exchanging = !this.#exchanging;
      return frame;
    });
  }

  /** The decoded message of the peer's next frame, or CLOSED when it is the peer's close. */
  open<T>(data: Uint8Array, decode: (payload: Uint8Array) => T | null): Promise<T | typeof CLOSED> {
    return this.#mutex.run(async () => {
      if (this.#end) throw ended(this.#end);
      if (this.#received >= FRAME_LIMIT) throw await this.#finish('frame_limit');
      // The initiator takes a response while one is awaited, the responder a request while idle.
      const message: FrameType = this.#role === 'initiator' ? 'response' : 'request';
      const takesMessage = this.#exchanging === (this.#role === 'initiator');
      let type: FrameType;
      let payload: Uint8Array;
      try {
        const frame = parseFrame(data);
        if (!equalBytes(frame.header.sessionId, this.sessionId)) {
          throw new FrameRejection('wrong_session');
        }
        type = frame.header.type;
        if (type !== 'close' && !(type === message && takesMessage)) {
          throw new FrameRejection('unexpected_frame_type');
        }
        if (frame.header.counter !== this.#received) {
          throw new FrameRejection('counter_out_of_order');
        }
        payload = await this.#openFrame(frame);
      } catch (error) {
        if (!(error instanceof FrameRejection)) throw error;
        if (error.followsOpening) throw await this.#reject(error.reason);
        throw new SessionFrameError({ kind: 'rejected', reason: error.reason }, { cause: error });
      }
      if (type === 'close') {
        if (payload.length !== 0) throw await this.#reject('invalid_message');
        await this.#finish('peer_closed');
        return CLOSED;
      }
      const decoded = decode(payload);
      if (decoded === null) throw await this.#reject('invalid_message');
      this.#exchanging = !this.#exchanging;
      return decoded;
    });
  }

  /** Ends the session: the close frame to send, or null when it had already ended. */
  close(): Promise<Uint8Array | null> {
    return this.#mutex.run(async () => {
      if (this.#end) return null;
      let frame: Uint8Array | null = null;
      try {
        frame = await this.#seal('close', new Uint8Array(0));
      } catch (error) {
        if (!(error instanceof SessionFrameError)) throw error;
      }
      if (!this.#end) await this.#finish('closed');
      return frame;
    });
  }

  /** Seals a frame at the next counter. Only inside the mutex. */
  async #seal(type: FrameType, payload: Uint8Array): Promise<Uint8Array> {
    if (payload.length > MAX_PAYLOAD) throw new SessionFrameError({ kind: 'message_too_large' });
    if (this.#sent >= FRAME_LIMIT) throw await this.#finish('frame_limit');
    const header = { type, sessionId: this.sessionId, counter: this.#sent };
    let frame: Uint8Array | null;
    try {
      frame = await sealFrame(this.#sender, header, payload);
    } catch (error) {
      throw await this.#finish('closed', error);
    }
    if (!frame) throw new SessionFrameError({ kind: 'message_too_large' });
    this.#sent++;
    return frame;
  }

  /**
   * The payload of a frame whose header checked out. The received counter moves once the
   * ciphertext opens, whatever its padding, as the context's sequence number has. Only inside the
   * mutex.
   */
  async #openFrame(frame: Frame): Promise<Uint8Array> {
    let payload: Uint8Array;
    try {
      payload = await openFrame(this.#recipient, frame);
    } catch (error) {
      // A provider fault while opening is a frame that did not open: refused, changing nothing.
      if (!(error instanceof FrameRejection)) {
        throw new FrameRejection('frame_unseal_failed', { cause: error });
      }
      if (error.reason === 'invalid_padding') this.#received++;
      throw error;
    }
    this.#received++;
    return payload;
  }

  /** Ends the session for a frame that opened and broke the rules. Only inside the mutex. */
  async #reject(reason: FrameRejectionReason): Promise<SessionFrameError> {
    await this.#finish('frame_rejected');
    return new SessionFrameError({ kind: 'rejected', reason });
  }

  /**
   * Ends the session and releases both contexts, for forward secrecy. A context that fails to
   * release is never used again either way, so its failure is not the caller's to handle. Only
   * inside the mutex.
   *
   * Only an ending releases the contexts. A session dropped while open keeps its keys until the
   * garbage collector takes it, if ever, so the session client must close() every session it
   * abandons, a failed or replaced one included.
   */
  async #finish(end: SessionEnd, cause?: unknown): Promise<SessionFrameError> {
    this.#end = end;
    await Promise.allSettled([this.#sender.release(), this.#recipient.release()]);
    return ended(end, cause);
  }
}

function ended(end: SessionEnd, cause?: unknown): SessionFrameError {
  return new SessionFrameError({ kind: 'ended', end }, cause === undefined ? {} : { cause });
}

function counter(value: number, name: string): number {
  if (typeof value !== 'number') throw new TypeError(`session: ${name} is not a number`);
  if (!Number.isInteger(value) || value < 0 || value > FRAME_LIMIT) {
    throw new RangeError(`session: ${name} is not a counter`);
  }
  return value;
}

/**
 * The initiator's open session: it seals one request at a time, and only once the response to
 * the one before has opened (session.md, property 8), and opens each response.
 */
export class InitiatorSession {
  readonly #channel: SessionChannel;

  constructor(init: SessionChannelInit) {
    this.#channel = new SessionChannel('initiator', init);
  }

  get sessionId(): Uint8Array {
    return new Uint8Array(this.#channel.sessionId);
  }

  /** Null while the session is open. */
  get end(): SessionEnd | null {
    return this.#channel.end;
  }

  /**
   * The request frame for `request`, only while no request is in flight: out_of_turn otherwise.
   * Throws SessionFrameError, sealing nothing, for a request that breaks a rule or is too large.
   */
  async seal(request: SessionRequest): Promise<Uint8Array> {
    const payload = encodeSessionRequest(request);
    if (!payload) throw new SessionFrameError({ kind: 'invalid_message' });
    return this.#channel.seal(payload);
  }

  /** Opens the responder's frame: the response to the request in flight, or a close. */
  async open(frame: Uint8Array): Promise<InitiatorEvent> {
    const response = await this.#channel.open(frame, decodeSessionResponse);
    return response === CLOSED ? { kind: 'closed' } : { kind: 'response', response };
  }

  /** Ends the session: the close frame to send, or null when it had already ended. */
  close(): Promise<Uint8Array | null> {
    return this.#channel.close();
  }
}

/** The responder's open session: it opens one request at a time and seals its response. */
export class ResponderSession {
  readonly #channel: SessionChannel;

  constructor(init: SessionChannelInit) {
    this.#channel = new SessionChannel('responder', init);
  }

  get sessionId(): Uint8Array {
    return new Uint8Array(this.#channel.sessionId);
  }

  /** Null while the session is open. */
  get end(): SessionEnd | null {
    return this.#channel.end;
  }

  /** Opens the initiator's frame: a request when none waits for its response, or a close. */
  async open(frame: Uint8Array): Promise<ResponderEvent> {
    const request = await this.#channel.open(frame, decodeSessionRequest);
    return request === CLOSED ? { kind: 'closed' } : { kind: 'request', request };
  }

  /** The response frame for the request waiting: out_of_turn when none waits. */
  async seal(response: SessionResponse): Promise<Uint8Array> {
    const payload = encodeSessionResponse(response);
    if (!payload) throw new SessionFrameError({ kind: 'invalid_message' });
    return this.#channel.seal(payload);
  }

  /** Ends the session: the close frame to send, or null when it had already ended. */
  close(): Promise<Uint8Array | null> {
    return this.#channel.close();
  }
}
