// The client's side of its session with the coordinator, from the engine's docs/spec/session.md
// ("The client"), matching its SessionClient made to leave every resend to its caller. It opens a
// session when it first needs one: with a fresh roster, and only to the responder the hint names
// once its own roster lists that responder as holding node.route. It carries one request at a
// time, in the order they were made. It never sends a request again: once a request frame has
// left, any failure without an authenticated response back is outcome_unknown. Before each request
// it closes the session, then opens a new one, once less than its reopen margin is left of the
// maximum age the accept stated; it refreshes a roster past the bound, and closes the session when
// the responder's roster entry, the epoch or its node.route changed since the handshake. Nothing of
// a session is persisted.
import { toHex } from '../bytes';
import type { CryptoProvider } from '../crypto/provider';
import { isTokenString } from '../protocol/signed-object';
import { wholeSeconds } from '../protocol/signed-object-verifier';
import {
  type CarrierAnswer,
  type CoordinatorProblem,
  type SessionCarrier,
  checkedReason,
  isRosterChanged,
  ownMember,
  RequestNotSent,
  UNRECOGNIZED_REASON,
  unsignedJsonObject,
} from './carrier';
import {
  type InitiatorSession,
  type SessionEnd,
  type SessionFrameFailure,
  SessionFrameError,
} from './channel';
import type { HandshakeClock } from './clock-offset';
import { frameRejectionReasons } from './frame';
import { type SessionRejectionReason, SessionRejection } from './handshake';
import { type AcceptedSession, type SessionIdentity, SessionInitiator } from './initiator';
import type { SessionRequest, SessionResponse } from './message';
import { Mutex } from './mutex';
import type { SessionRoster, SessionRosterSnapshot } from './roster-port';

/** Why a session the client held ended; stable, and used as log and metric labels. */
export const clientSessionEnds = [
  /** The client closed it. */
  'closed',
  /** The coordinator sent close. */
  'peer_closed',
  /** A frame did not open here, or the coordinator refused the client's. */
  'frame_rejected',
  /** The coordinator no longer holds the session, as after a restart. */
  'session_unknown',
  /** The responder's entry in the client's roster changed. */
  'roster_entry_changed',
  /** The epoch of the client's roster changed. */
  'epoch_changed',
  /** The client's roster no longer lists the responder as holding node.route. */
  'responder_not_routing',
  /** The client's roster is past the freshness bound, even after asking the directory. */
  'client_roster_stale',
  /**
   * Less than the reopen margin was left of the maximum age the accept stated, so the client
   * closed it before it opened the next.
   */
  'expiring',
  /** 2^32 frames were sealed or opened in one direction. */
  'frame_limit',
  /** The coordinator refused an exchange for another reason. */
  'exchange_refused',
  /** No answer came back to a request, so the two ends may be out of step. */
  'unreachable',
] as const;

export type ClientSessionEnd = (typeof clientSessionEnds)[number];

/** Why the client could not carry a request, or would not trust what it reached. */
export type ClientFailureDetail =
  /** No checkpoint for the roster held is within the bound, even after asking the directory. */
  | { readonly kind: 'client_roster_stale' }
  /**
   * The responder the coordinator names does not hold node.route in the client's roster, even
   * after asking the directory; nothing was sent to it. Its id is the coordinator's word: as it was
   * sent when it is a token, printable ASCII without spaces of at most 255 characters; otherwise its
   * first 64 UTF-16 code units with each outside printable ASCII, and each backslash, as \uXXXX,
   * then "..." if cut. Nothing the coordinator sends can forge a log line through it.
   */
  | { readonly kind: 'responder_not_routing'; readonly responder: string }
  /** The handshake was refused here, or could not be made. */
  | { readonly kind: 'handshake'; readonly reason: SessionRejectionReason }
  /** A request could not be sealed, or a frame was refused. */
  | { readonly kind: 'frame'; readonly failure: SessionFrameFailure }
  /** The client has closed: it sends nothing more. */
  | { readonly kind: 'client_closed' }
  /** The coordinator refused. */
  | { readonly kind: 'refused'; readonly problem: CoordinatorProblem }
  /** No answer the API defines came back, and nothing of a request frame can have left. */
  | { readonly kind: 'coordinator_unreachable' }
  /**
   * Something the client depends on failed outside the protocol: the crypto provider, the roster
   * port or the clock threw what none of them should. The original error is its cause. It is
   * never thrown once a request frame may have left: that is outcome_unknown.
   */
  | { readonly kind: 'internal_error' }
  /**
   * A request frame left the client and no authenticated response came back, for the failure
   * wrapped: the request may or may not have been carried out, and nothing outside the session can
   * settle which. With retry 'same-bytes', the spec has a client that resends send the same bytes
   * again in a new session; whether to is the caller's, and a caller that does must pass
   * `{ resend: true }` to send(), so that the answer to the repeat is read as the engine's client
   * reads it. Every failure of a resend is outcome_unknown with retry null: it is never sent a
   * third time.
   */
  | {
      readonly kind: 'outcome_unknown';
      readonly failure: ClientFailure;
      readonly retry: 'same-bytes' | null;
    };

export class ClientFailure extends Error {
  readonly detail: ClientFailureDetail;
  /** A stable string, as the engine's ClientFailure.reason: safe as a log field or metric label. */
  readonly reason: string;

  constructor(detail: ClientFailureDetail, options?: ErrorOptions) {
    const reason = reasonOf(detail);
    super(`session client: ${reason}`, options);
    this.name = 'ClientFailure';
    this.detail = detail;
    this.reason = reason;
  }
}

function reasonOf(detail: ClientFailureDetail): string {
  switch (detail.kind) {
    case 'handshake':
      return detail.reason;
    case 'frame': {
      const { failure } = detail;
      if (failure.kind === 'rejected') return failure.reason;
      if (failure.kind === 'ended') return failure.end;
      return failure.kind;
    }
    case 'refused':
      return detail.problem.reason;
    default:
      return detail.kind;
  }
}

/** The client's clock: the handshake's, which must keep counting through device sleep. */
export type SessionClientClock = HandshakeClock;

/** A session as it opens, with what the engine's client logs as session_opened. */
export interface OpenedSession {
  /** 32 lowercase hex digits. */
  readonly sessionId: string;
  /** The responder's roster id, checked under the client's roster. */
  readonly responder: string;
  readonly rosterVersion: bigint;
  readonly epoch: bigint;
  /** The responder's clock less this one's, as the handshake showed it, in whole seconds. */
  readonly clockOffsetSeconds: bigint;
  /** How far either way the offset may be, in whole seconds, rounded up. */
  readonly clockOffsetBoundSeconds: bigint;
  /** The accept was checked under a roster accepted under the development key. */
  readonly acceptedUnderDevelopmentKey: boolean;
}

/** A session as it ends, with what the engine's client logs as session_closed. */
export interface EndedSession {
  readonly sessionId: string;
  readonly responder: string;
  readonly reason: ClientSessionEnd;
}

export interface SendOptions {
  /** The request's exact bytes were sent before, and may have been carried out: see send(). */
  readonly resend?: boolean;
}

export interface SessionClientOptions<SigningKey, DecapsulationKey> {
  readonly crypto: CryptoProvider<SigningKey, DecapsulationKey>;
  readonly identity: SessionIdentity<SigningKey>;
  readonly roster: SessionRoster;
  readonly carrier: SessionCarrier;
  readonly clock: SessionClientClock;
  /**
   * How much of the maximum age an accept states must be left, in whole seconds, for the session to
   * carry a request: with less, the client closes it, then opens a new one. From 5 to 300; 30 by
   * default. It is capped at a tenth of the stated age, so a short session keeps most of its life.
   */
  readonly reopenMarginSeconds?: number;
  /** Handed each session as it opens. It must not throw; a throw is ignored. */
  readonly onSessionOpened?: (session: OpenedSession) => void;
  /** Handed each session as it ends. It must not throw; a throw is ignored. */
  readonly onSessionEnded?: (session: EndedSession) => void;
}

interface OpenSession {
  readonly session: InitiatorSession;
  readonly sessionId: string;
  readonly responder: string;
  /** The responder's entry and the epoch in the roster the accept was checked under. */
  readonly entry: string | undefined;
  readonly epoch: bigint;
  /** The maximum age its accept stated, in milliseconds; null when it stated none. */
  readonly maxAgeMilliseconds: number | null;
  /** The monotonic clock just after its accept passed its checks. */
  readonly acceptedAt: number;
}

type Exchanged =
  | { readonly kind: 'response'; readonly response: SessionResponse }
  /**
   * The session ended, after the request frame left when `sent`. When it `reopens`, the spec has
   * a client that resends carry the request once more in a new session.
   */
  | {
      readonly kind: 'ended';
      readonly end: ClientSessionEnd;
      readonly failure: ClientFailure;
      readonly reopens: boolean;
      readonly sent: boolean;
    }
  /** The request could not be sealed, and nothing changed: the session goes on. */
  | { readonly kind: 'unsealed'; readonly failure: ClientFailure };

const failure = (detail: ClientFailureDetail, cause?: unknown) =>
  new ClientFailure(detail, cause === undefined ? {} : { cause });
/** `error` as a ClientFailure: itself, or internal_error with it as the cause. */
const clientFailure = (error: unknown) =>
  error instanceof ClientFailure ? error : failure({ kind: 'internal_error' }, error);

/** Releases Ki; a provider that fails to is not the failure being reported. */
const released = (initiator: { release(): Promise<void> }) =>
  initiator.release().catch(() => undefined);

/**
 * A roster id the coordinator named, safe to log: a token as it is; anything else cut to 64 code
 * units, each outside printable ASCII, and each backslash, escaped as \uXXXX.
 */
function shownId(id: string): string {
  if (isTokenString(id as unknown)) return id;
  const escaped = Array.from({ length: Math.min(id.length, 64) }, (_, index) => {
    const unit = id.charCodeAt(index);
    return unit >= 0x20 && unit <= 0x7e && unit !== 0x5c
      ? String.fromCharCode(unit)
      : `\\u${unit.toString(16).padStart(4, '0')}`;
  }).join('');
  return id.length > 64 ? `${escaped}...` : escaped;
}

const outcomeUnknown = (inner: ClientFailure) =>
  failure({ kind: 'outcome_unknown', failure: inner, retry: null }, inner);

/**
 * The failure of a resend: outcome_unknown, since the first may have been carried out, with retry
 * null, so it is never sent a third time. A client closed sent nothing, and says so.
 */
function resendFailure(error: ClientFailure): ClientFailure {
  const { detail } = error;
  if (detail.kind === 'client_closed') return error;
  if (detail.kind !== 'outcome_unknown') return outcomeUnknown(error);
  return detail.retry === null ? error : outcomeUnknown(detail.failure);
}

/**
 * The refusal a response is, as the engine's client reads one; null for a 2xx. Its reason comes
 * from a JSON body's `reason`, checked as every reason is, and is unrecognized_reason otherwise.
 */
function refusalOf(response: SessionResponse): CoordinatorProblem | null {
  if (response.status >= 200 && response.status < 300) return null;
  const body = unsignedJsonObject(response.body);
  const reason = body ? ownMember(body, 'reason') : undefined;
  return {
    status: response.status,
    reason: typeof reason === 'string' ? checkedReason(reason) : UNRECOGNIZED_REASON,
  };
}
const unreachable = (cause: unknown) => failure({ kind: 'coordinator_unreachable' }, cause);
const refused = (problem: CoordinatorProblem) => failure({ kind: 'refused', problem });
const frameFailure = (error: SessionFrameError) =>
  failure({ kind: 'frame', failure: error.failure }, error);

/** A refusal of the client's frame: frame_refused, frame_rejected, or a reason a frame is refused for. */
function isFrameRefusal(problem: CoordinatorProblem): boolean {
  return (
    problem.reason === 'frame_refused' ||
    problem.reason === 'frame_rejected' ||
    (frameRejectionReasons as readonly string[]).includes(problem.reason)
  );
}

/** The range a reopen margin is held to, in seconds, and the margin a client takes by default. */
export const REOPEN_MARGIN_SECONDS = { minimum: 5, maximum: 300, default: 30 } as const;

export class SessionClient<SigningKey, DecapsulationKey> {
  readonly #options: SessionClientOptions<SigningKey, DecapsulationKey>;
  readonly #reopenMarginMilliseconds: number;
  /** The turn: one call at a time, in the order they were made (property 8, with the session's). */
  readonly #turn = new Mutex();
  #current: OpenSession | null = null;
  #closed = false;

  constructor(options: SessionClientOptions<SigningKey, DecapsulationKey>) {
    const margin = options.reopenMarginSeconds ?? REOPEN_MARGIN_SECONDS.default;
    if (
      !Number.isSafeInteger(margin) ||
      margin < REOPEN_MARGIN_SECONDS.minimum ||
      margin > REOPEN_MARGIN_SECONDS.maximum
    ) {
      throw new RangeError('session client: reopenMarginSeconds is not from 5 to 300');
    }
    this.#options = options;
    this.#reopenMarginMilliseconds = margin * 1000;
  }

  /**
   * Sends `request` inside the session, opening one first if none is open, and answers its
   * response, whatever its status. Rejects with ClientFailure. Once a request frame may have left,
   * any failure is outcome_unknown, and the request is never sent again here.
   *
   * A caller sending the same bytes again, as an outcome_unknown with retry 'same-bytes' allows,
   * must pass `{ resend: true }`. The first may have been carried out, so then every failure is
   * outcome_unknown, and so is every answer outside 2xx but 409 roster_changed, which the
   * coordinator refuses before recording anything of a request: the repeat, checked again in full,
   * refused as replayed or for the standing or budget the first spent, says nothing of the first.
   */
  send(request: SessionRequest, options: SendOptions = {}): Promise<SessionResponse> {
    const resend = options.resend === true;
    return this.#turn.run(async () => {
      try {
        const response = await this.#send(request);
        const refusal = resend ? refusalOf(response) : null;
        if (!refusal || isRosterChanged(refusal)) return response;
        throw outcomeUnknown(refused(refusal));
      } catch (error) {
        const thrown = clientFailure(error);
        throw resend ? resendFailure(thrown) : thrown;
      }
    });
  }

  /**
   * Closes the open session and opens a new one when it has less than its margin left of the
   * maximum age its accept stated, as a request would before it is sent, so a session left idle,
   * or one the app comes back to from the background, is renewed before the coordinator ends it.
   * Call it when the app returns to the foreground. While a call holds the turn, as a request
   * waiting for its answer does, it does nothing: a request in flight is never cut, and the next
   * request checks again before it is sent. Rejects only when it closed the session and could not
   * open the next.
   */
  async resumed(): Promise<void> {
    const current = this.#current;
    if (this.#turn.busy || this.#closed || !current || !this.#isExpiring(current)) return;
    await this.#turn.run(async () => {
      await this.#openSession().catch((error: unknown) => {
        throw clientFailure(error);
      });
    });
  }

  /** Sends close for the open session, if any, and ends the client: every later call is refused. */
  close(): Promise<void> {
    return this.#turn.run(async () => {
      if (this.#closed) return;
      this.#closed = true;
      if (this.#current) {
        await this.#end(this.#current, 'closed', true).catch((error: unknown) => {
          throw clientFailure(error);
        });
      }
    });
  }

  async #send(request: SessionRequest): Promise<SessionResponse> {
    if (this.#closed) throw failure({ kind: 'client_closed' });
    const open = await this.#openSession();
    const exchanged = await this.#exchange(request, open);
    switch (exchanged.kind) {
      case 'response':
        return exchanged.response;
      case 'unsealed':
        throw exchanged.failure;
      case 'ended':
        await this.#end(open, exchanged.end, false);
        if (!exchanged.sent) throw exchanged.failure;
        throw failure(
          {
            kind: 'outcome_unknown',
            failure: exchanged.failure,
            retry: exchanged.reopens ? 'same-bytes' : null,
          },
          exchanged.failure,
        );
    }
  }

  // Opening

  /**
   * The open session, closed first when the roster moved under it; a new one when none is open. A
   * roster past the bound is refreshed first, and ends the session if it stays past it.
   */
  async #openSession(): Promise<OpenSession> {
    let current = this.#current;
    if (current && this.#isExpiring(current)) {
      // Closed before the next hello, so the identity's other session, if any, is never the one
      // the coordinator ends to make room for it.
      await this.#end(current, 'expiring', true);
      current = null;
    }
    if (current) {
      let held: SessionRosterSnapshot;
      try {
        held = await this.#options.roster.fresh();
      } catch (error) {
        await this.#end(current, 'client_roster_stale', true);
        throw error;
      }
      const reason = this.#reasonToReopen(current, held);
      if (!reason) return current;
      await this.#end(current, reason, true);
    }
    return this.#handshake();
  }

  /**
   * Why `open` must close before the next request under `held`: the epoch, or the responder's
   * entry, is not the one at the handshake, or the responder no longer holds node.route now, as
   * when its binding expired or its role was edited. Null when it may carry the request.
   */
  #reasonToReopen(open: OpenSession, held: SessionRosterSnapshot): ClientSessionEnd | null {
    if (held.epoch !== open.epoch) return 'epoch_changed';
    if (held.entryKey(open.responder) !== open.entry) return 'roster_entry_changed';
    if (!held.holds('node.route', open.responder, this.#now())) return 'responder_not_routing';
    return null;
  }

  /**
   * Whether `open` has less than the reopen margin left of the maximum age its accept stated, the
   * margin capped at a tenth of that age; never for an accept that stated none, which is left to
   * the coordinator's refusal. Its age runs on the monotonic clock, which counts device sleep, so a
   * device that wakes after an hour does not take an old session for a young one; a reading that
   * is no number reopens it. The engine's worker keeps a lead beside the margin for the longest
   * claim it waits on; this client waits on no claim, so it keeps none.
   */
  #isExpiring(open: OpenSession): boolean {
    const maxAge = open.maxAgeMilliseconds;
    if (maxAge === null) return false;
    const sinceAccept = this.#options.clock.elapsedMilliseconds() - open.acceptedAt;
    if (!Number.isFinite(sinceAccept)) return true;
    return maxAge - sinceAccept < Math.min(this.#reopenMarginMilliseconds, maxAge / 10);
  }

  /**
   * Opens a session: with a fresh roster, to a routing responder; caught up once when the accept
   * was signed under a newer roster or the hello under an epoch the coordinator has left, and
   * shaken again once when the coordinator lost the pending session before the finish.
   */
  async #handshake(): Promise<OpenSession> {
    const { roster, carrier } = this.#options;
    let caughtUp = false;
    let finishResent = false;
    for (;;) {
      const { responder, held } = await this.#routingResponder(await roster.fresh());
      const initiator = await this.#initiator(responder, held);
      let answer: CarrierAnswer<Uint8Array>;
      try {
        answer = await carrier.open(initiator.hello);
      } catch (cause) {
        await released(initiator);
        throw unreachable(cause);
      }
      if (answer.kind === 'refused') {
        await released(initiator);
        if (answer.problem.reason !== 'stale_epoch' || caughtUp) throw refused(answer.problem);
      } else {
        const accepted = await this.#accept(initiator, answer.value, caughtUp);
        if (accepted) {
          // Its age runs from just after the accept passed its checks: before the coordinator
          // starts its own count, at the finish, so this measure runs ahead of the coordinator's.
          const acceptedAt = this.#options.clock.elapsedMilliseconds();
          const problem = await this.#sendFinish(accepted);
          if (!problem) return this.#opened(accepted, responder, held, acceptedAt);
          if (problem.reason !== 'session_unknown' || finishResent) throw refused(problem);
          finishResent = true;
          continue;
        }
      }
      // Signed under a roster newer than the client's, or refused for an epoch it has left: catch
      // up, and shake hands again.
      caughtUp = true;
      await roster.refresh();
    }
  }

  /**
   * The responder the hint names, once `held` lists it as routing; otherwise after asking the
   * directory once for a newer roster that does. Either way the roster must still be fresh once
   * the hint is back, since the hint and a refresh can take as long as a call may.
   */
  async #routingResponder(
    held: SessionRosterSnapshot,
  ): Promise<{ responder: string; held: SessionRosterSnapshot }> {
    const { roster, carrier } = this.#options;
    let answer;
    try {
      answer = await carrier.responder();
    } catch (cause) {
      throw unreachable(cause);
    }
    if (answer.kind === 'refused') throw refused(answer.problem);
    const responder = answer.value.id;
    let routing = held;
    if (!routing.holds('node.route', responder, this.#now())) {
      routing = await roster.refresh();
      if (!routing.holds('node.route', responder, this.#now())) {
        throw failure({ kind: 'responder_not_routing', responder: shownId(responder) });
      }
    }
    if (!roster.isFresh(this.#now())) throw failure({ kind: 'client_roster_stale' });
    return { responder, held: routing };
  }

  async #initiator(
    responder: string,
    held: SessionRosterSnapshot,
  ): Promise<SessionInitiator<SigningKey, DecapsulationKey>> {
    const { crypto, identity, clock } = this.#options;
    try {
      return await SessionInitiator.create({ crypto, identity, responder, roster: held, clock });
    } catch (error) {
      if (error instanceof SessionRejection) {
        throw failure({ kind: 'handshake', reason: error.reason }, error);
      }
      throw error;
    }
  }

  /**
   * The accept checked, or null when it was signed under a newer roster and the client has not yet
   * caught up. Ki is released whenever the accept does not pass.
   */
  async #accept(
    initiator: SessionInitiator<SigningKey, DecapsulationKey>,
    accept: Uint8Array,
    caughtUp: boolean,
  ): Promise<AcceptedSession | null> {
    try {
      return await initiator.accept(accept);
    } catch (error) {
      await released(initiator);
      if (!(error instanceof SessionRejection)) throw error;
      if (error.reason === 'roster_stale' && !caughtUp) return null;
      throw failure({ kind: 'handshake', reason: error.reason }, error);
    }
  }

  /**
   * Sends the finish frame, which the coordinator answers with no frame; its refusal, if any. A
   * session whose finish does not go through is released, never used.
   */
  async #sendFinish(accepted: AcceptedSession): Promise<CoordinatorProblem | null> {
    let answer: CarrierAnswer<Uint8Array | null>;
    try {
      answer = await this.#options.carrier.exchange(accepted.finish);
    } catch (cause) {
      await accepted.session.close();
      throw unreachable(cause);
    }
    if (answer.kind === 'answer') return null;
    await accepted.session.close();
    return answer.problem;
  }

  #opened(
    accepted: AcceptedSession,
    responder: string,
    held: SessionRosterSnapshot,
    acceptedAt: number,
  ): OpenSession {
    const open: OpenSession = {
      session: accepted.session,
      sessionId: toHex(accepted.session.sessionId),
      responder,
      entry: held.entryKey(responder),
      epoch: held.epoch,
      maxAgeMilliseconds: accepted.maxAgeSeconds === null ? null : accepted.maxAgeSeconds * 1000,
      acceptedAt,
    };
    this.#current = open;
    notify(this.#options.onSessionOpened, {
      sessionId: open.sessionId,
      responder,
      rosterVersion: held.signers.rosterVersion,
      epoch: held.epoch,
      clockOffsetSeconds: accepted.clockOffset.offsetSeconds,
      clockOffsetBoundSeconds: accepted.clockOffset.boundSeconds,
      acceptedUnderDevelopmentKey: accepted.acceptedUnderDevelopmentKey,
    });
    return open;
  }

  // Exchanging

  async #exchange(request: SessionRequest, open: OpenSession): Promise<Exchanged> {
    let frame: Uint8Array;
    try {
      frame = await open.session.seal(request);
    } catch (error) {
      if (!(error instanceof SessionFrameError)) throw error;
      if (error.failure.kind !== 'ended') return { kind: 'unsealed', failure: frameFailure(error) };
      return {
        kind: 'ended',
        end: clientEnd(error.failure.end),
        failure: frameFailure(error),
        reopens: true,
        sent: false,
      };
    }
    let answer: CarrierAnswer<Uint8Array | null>;
    try {
      answer = await this.#options.carrier.exchange(frame);
    } catch (cause) {
      const sent = !(cause instanceof RequestNotSent);
      return {
        kind: 'ended',
        end: 'unreachable',
        failure: unreachable(cause),
        reopens: false,
        sent,
      };
    }
    if (answer.kind === 'refused') {
      const { problem } = answer;
      if (problem.reason === 'session_unknown') {
        return {
          kind: 'ended',
          end: 'session_unknown',
          failure: refused(problem),
          reopens: true,
          sent: true,
        };
      }
      if (isFrameRefusal(problem)) {
        return {
          kind: 'ended',
          end: 'frame_rejected',
          failure: refused(problem),
          reopens: true,
          sent: true,
        };
      }
      return {
        kind: 'ended',
        end: 'exchange_refused',
        failure: refused(problem),
        reopens: false,
        sent: true,
      };
    }
    if (answer.value === null) {
      // A request answered with no frame: the two ends are out of step, and it may have run.
      return {
        kind: 'ended',
        end: 'unreachable',
        failure: unreachable(undefined),
        reopens: false,
        sent: true,
      };
    }
    try {
      const event = await open.session.open(answer.value);
      if (event.kind === 'response') return { kind: 'response', response: event.response };
      const closed = new SessionFrameError({ kind: 'ended', end: 'peer_closed' });
      return {
        kind: 'ended',
        end: 'peer_closed',
        failure: frameFailure(closed),
        reopens: true,
        sent: true,
      };
    } catch (error) {
      // The channel refuses only with SessionFrameError; anything else is a frame that did not
      // open all the same.
      const refusal =
        error instanceof SessionFrameError
          ? error
          : new SessionFrameError(
              { kind: 'rejected', reason: 'frame_unseal_failed' },
              { cause: error },
            );
      return {
        kind: 'ended',
        end: 'frame_rejected',
        failure: frameFailure(refusal),
        reopens: true,
        sent: true,
      };
    }
  }

  // Ending

  /**
   * Drops `open`, sending close first when asked, and releases its keys either way; the answer to
   * a close is not waited on for anything.
   */
  async #end(open: OpenSession, reason: ClientSessionEnd, sendingClose: boolean): Promise<void> {
    if (this.#current === open) this.#current = null;
    const close = await open.session.close();
    if (sendingClose && close) {
      try {
        await this.#options.carrier.exchange(close);
      } catch {
        // Nothing waits on a close's answer.
      }
    }
    notify(this.#options.onSessionEnded, {
      sessionId: open.sessionId,
      responder: open.responder,
      reason,
    });
  }

  #now(): bigint {
    return wholeSeconds(this.#options.clock.now());
  }
}

function clientEnd(end: SessionEnd): ClientSessionEnd {
  switch (end) {
    case 'peer_closed':
    case 'closed':
    case 'frame_rejected':
    case 'frame_limit':
      return end;
  }
}

function notify<T>(callback: ((value: T) => void) | undefined, value: T): void {
  try {
    callback?.(value);
  } catch {
    // The callback's own failure is not the session's.
  }
}
