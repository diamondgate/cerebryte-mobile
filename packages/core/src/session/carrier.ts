// How the session client reaches the coordinator's session operations, from the engine's
// docs/spec/session.md ("Over the API", "The client"), matching its SessionCarrier, CarrierAnswer,
// CoordinatorProblem and RequestNotSent. Nothing a carrier carries is trusted: the client checks
// the hint against its own roster and the handshake under it, and every frame opens only under the
// session's keys.
import { utf8Text } from '../protocol/strict-json';

/** What the coordinator answered: what was asked for, or a refusal with its reason. */
export type CarrierAnswer<Value> =
  | { readonly kind: 'answer'; readonly value: Value }
  | { readonly kind: 'refused'; readonly problem: CoordinatorProblem };

/** A refusal: its HTTP status, its reason, and on a 503 or a 429 when to try again. */
export interface CoordinatorProblem {
  readonly status: number;
  /** The coordinator's reason once checkedReason passed it, so safe to log and use as a label. */
  readonly reason: string;
  /** Seconds, from Retry-After. */
  readonly retryAfterSeconds?: number;
}

/** Stands in for a reason that is not one. */
export const UNRECOGNIZED_REASON = 'unrecognized_reason';

/**
 * `reason` when it is 1 to 64 lowercase ASCII letters, digits and underscores, starting with a
 * letter, as every reason the API defines is; UNRECOGNIZED_REASON otherwise, so text that could
 * forge a log line or drive a terminal is never taken as one.
 */
export function checkedReason(reason: unknown): string {
  return typeof reason === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(reason)
    ? reason
    : UNRECOGNIZED_REASON;
}

/**
 * A request checked under a roster replaced before it was applied: 409 roster_changed, which the
 * coordinator answers before it records anything of the request, so the same bytes may be sent
 * again and their outcome is that of the next answer.
 */
export function isRosterChanged(problem: CoordinatorProblem): boolean {
  return problem.status === 409 && problem.reason === 'roster_changed';
}

/**
 * The JSON object an unsigned answer holds, read as leniently as the engine's client reads one: any
 * well-formed UTF-8 JSON object, a member given twice taken at its last. Null for anything else.
 */
export function unsignedJsonObject(body: Uint8Array): Readonly<Record<string, unknown>> | null {
  const text = utf8Text(body);
  if (text === null) return null;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** `object`'s own member `name`, never one it inherits. */
export function ownMember(object: Readonly<Record<string, unknown>>, name: string): unknown {
  return Object.hasOwn(object, name) ? object[name] : undefined;
}

/** Who answers sessions, as the coordinator says: a hint, checked against the client's roster. */
export interface ResponderHint {
  /** The responder's roster id. */
  readonly id: string;
}

/**
 * The session operations, each sent once and never retried. A call that rejects had no answer the
 * API defines. It rejects with RequestNotSent only when nothing of the call can have left, such as
 * a refused connection; any other failure, a timeout included, leaves it unknown whether the call
 * arrived.
 */
export interface SessionCarrier {
  /** GET /sessions/responder: the responder the coordinator says answers sessions. */
  responder(): Promise<CarrierAnswer<ResponderHint>>;
  /** POST /sessions: sends a signed hello, and answers the accept's exact bytes. */
  open(hello: Uint8Array): Promise<CarrierAnswer<Uint8Array>>;
  /**
   * POST /sessions/frames: sends one frame, and answers the coordinator's frame, or null when it
   * answers none (204), as for a finish or a close.
   */
  exchange(frame: Uint8Array): Promise<CarrierAnswer<Uint8Array | null>>;
}

/**
 * A carrier's failure before anything of its call left the device: the connection was never made,
 * so a request frame that was not sent may be sent again in a new session.
 */
export class RequestNotSent extends Error {
  constructor(options?: ErrorOptions) {
    super('session carrier: the request was not sent', options);
    this.name = 'RequestNotSent';
  }
}
