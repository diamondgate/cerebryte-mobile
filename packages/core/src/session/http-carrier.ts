// The session carrier over HTTP straight to the coordinator, on the LAN or a VPN, from the engine's
// API (Sources/CerebryteAPI/openapi.yaml: getSessionResponder, openSession, exchangeSessionFrame)
// and its APICarrier. The fetch is injected, React Native's or a test's, so the core imports
// nothing. Each call is sent once and never retried; an answer the API does not define for the
// operation throws, as the engine's generated client does. Nothing of a body is logged. The hint
// and refusals are unsigned JSON, read as leniently as the engine's client reads them: only the
// members used are checked, and any other is ignored. Signed objects pass through as bytes.
import { utf8Text } from '../protocol/strict-json';
import {
  type CarrierAnswer,
  type CoordinatorProblem,
  type ResponderHint,
  type SessionCarrier,
  checkedReason,
  RequestNotSent,
} from './carrier';
import { MAX_FRAME_LENGTH } from './frame';

/** What the carrier reads of a fetch answer. */
export interface CarrierFetchResponse {
  readonly status: number;
  readonly headers: { get(name: string): string | null };
  arrayBuffer(): Promise<ArrayBuffer>;
}

/** What the carrier hands its fetch: never credentials, cookies or a cache. */
export interface CarrierFetchInit {
  readonly method: 'GET' | 'POST';
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: Uint8Array;
  /** An AbortSignal, aborted when the call runs past its timeout. */
  readonly signal: unknown;
  readonly credentials: 'omit';
  readonly cache: 'no-store';
  readonly redirect: 'error';
}

export type CarrierFetch = (url: string, init: CarrierFetchInit) => Promise<CarrierFetchResponse>;

export interface DirectHttpCarrierOptions {
  /** The coordinator's API root: http or https, a host, an optional path, no query or fragment. */
  readonly baseUrl: string;
  readonly fetch: CarrierFetch;
  /** How long a call may take, its answer's body included, in milliseconds. */
  readonly timeoutMs: number;
  /**
   * Whether `error`, thrown by fetch, certainly means nothing of the call left the device, as a
   * refused connection does. By default never: a fetch that cannot say so is taken as having sent.
   */
  readonly classifyNotSent?: (error: unknown) => boolean;
}

const SIGNED_OBJECT = 'application/vnd.cerebryte.signed-object';
const SESSION_FRAME = 'application/vnd.cerebryte.session-frame';
const JSON_TYPE = 'application/json';

/** Above the largest accept: a signed object with two X-Wing values and one signature. */
export const ACCEPT_LIMIT = 64 << 10;
/** Above any hint or refusal the session operations answer. */
export const JSON_ANSWER_LIMIT = 64 << 10;

const BASE_URL = /^https?:\/\/[^/?#\s@]+(\/[^?#\s]*)?$/i;

interface Timers {
  setTimeout(callback: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
  AbortController: new () => { readonly signal: unknown; abort(): void };
}

/** A carrier whose answer the API does not define, or that took longer than its timeout. */
export class CarrierError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(`session carrier: ${message}`, options);
    this.name = 'CarrierError';
  }
}

export function createDirectHttpCarrier(options: DirectHttpCarrierOptions): SessionCarrier {
  const { fetch, timeoutMs } = options;
  if (typeof options.baseUrl !== 'string' || !BASE_URL.test(options.baseUrl)) {
    throw new RangeError('session carrier: baseUrl is not an http or https API root');
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError('session carrier: timeoutMs is not a positive whole number');
  }
  if (typeof fetch !== 'function') throw new TypeError('session carrier: fetch is not a function');
  const root = options.baseUrl.replace(/\/+$/, '');
  const classifyNotSent = options.classifyNotSent ?? (() => false);
  const timers = globalThis as unknown as Timers;

  /** Runs one call under the timeout: `read` takes the answer, its body included. */
  async function call<T>(
    path: string,
    init: Pick<CarrierFetchInit, 'method' | 'headers' | 'body'>,
    read: (response: CarrierFetchResponse) => Promise<T>,
  ): Promise<T> {
    const controller = new timers.AbortController();
    let timedOut = false;
    const timer = timers.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    try {
      let response: CarrierFetchResponse;
      try {
        response = await fetch(`${root}${path}`, {
          ...init,
          signal: controller.signal,
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'error',
        });
      } catch (cause) {
        if (!timedOut && classifyNotSent(cause)) throw new RequestNotSent({ cause });
        throw new CarrierError(timedOut ? 'timed out' : 'fetch failed', { cause });
      }
      try {
        return await read(response);
      } catch (error) {
        if (timedOut) throw new CarrierError('timed out', { cause: error });
        throw error;
      }
    } finally {
      timers.clearTimeout(timer);
    }
  }

  return {
    responder: () =>
      call('/sessions/responder', { method: 'GET', headers: { accept: JSON_TYPE } }, async (r) => {
        if (r.status !== 200) return refusal(r);
        const hint = jsonObject(await bodyOf(r, JSON_TYPE, JSON_ANSWER_LIMIT));
        const responder = member(hint, 'responder');
        if (typeof responder !== 'string') throw new CarrierError('hint has no responder');
        if (!Number.isSafeInteger(member(hint, 'suite'))) {
          throw new CarrierError('hint has no integer suite');
        }
        const answer: ResponderHint = { id: responder };
        return { kind: 'answer', value: answer };
      }),
    open: (hello) =>
      call(
        '/sessions',
        {
          method: 'POST',
          headers: { 'content-type': SIGNED_OBJECT, accept: `${SIGNED_OBJECT}, ${JSON_TYPE}` },
          body: hello,
        },
        async (r) => {
          if (r.status !== 200) return refusal(r);
          return { kind: 'answer', value: await bodyOf(r, SIGNED_OBJECT, ACCEPT_LIMIT) };
        },
      ),
    exchange: (frame) =>
      call(
        '/sessions/frames',
        {
          method: 'POST',
          headers: { 'content-type': SESSION_FRAME, accept: `${SESSION_FRAME}, ${JSON_TYPE}` },
          body: frame,
        },
        async (r): Promise<CarrierAnswer<Uint8Array | null>> => {
          if (r.status === 204) return { kind: 'answer', value: null };
          if (r.status !== 200) return refusal(r);
          return { kind: 'answer', value: await bodyOf(r, SESSION_FRAME, MAX_FRAME_LENGTH) };
        },
      ),
  };
}

/** A Problem answer: a status of 400 or more, its reason checked, and Retry-After if sent. */
async function refusal(response: CarrierFetchResponse): Promise<CarrierAnswer<never>> {
  const { status } = response;
  if (!Number.isInteger(status) || status < 400 || status > 599) {
    throw new CarrierError(`undefined status ${String(status)}`);
  }
  const retryAfter = retryAfterOf(response.headers.get('retry-after'));
  const reason = member(jsonObject(await bodyOf(response, JSON_TYPE, JSON_ANSWER_LIMIT)), 'reason');
  if (typeof reason !== 'string') throw new CarrierError('refusal has no reason');
  const problem: CoordinatorProblem = {
    status,
    reason: checkedReason(reason),
    ...(retryAfter === undefined ? {} : { retryAfterSeconds: retryAfter }),
  };
  return { kind: 'refused', problem };
}

/** Retry-After as the API defines it, whole seconds; absent is undefined, anything else throws. */
function retryAfterOf(header: string | null): number | undefined {
  if (header === null) return undefined;
  const value = header.trim();
  if (!/^[+-]?\d{1,16}$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new CarrierError('Retry-After is not whole seconds');
  }
  return Number(value) + 0;
}

/** The body, once its media type is `type` and it is at most `limit` bytes. */
async function bodyOf(
  response: CarrierFetchResponse,
  type: string,
  limit: number,
): Promise<Uint8Array> {
  const contentType = response.headers.get('content-type');
  const essence = contentType?.split(';', 1)[0]?.trim().toLowerCase();
  if (essence !== type) throw new CarrierError(`answer is not ${type}`);
  const declared = response.headers.get('content-length');
  if (declared !== null && (!/^\d+$/.test(declared.trim()) || Number(declared) > limit)) {
    throw new CarrierError('answer is too large');
  }
  const body = new Uint8Array(await response.arrayBuffer());
  if (body.length > limit) throw new CarrierError('answer is too large');
  return body;
}

/** The JSON object `body` holds; a member given twice is taken at its last, as JSON.parse does. */
function jsonObject(body: Uint8Array): Readonly<Record<string, unknown>> {
  const text = utf8Text(body);
  if (text === null) throw new CarrierError('answer is not UTF-8');
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (cause) {
    throw new CarrierError('answer is not JSON', { cause });
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new CarrierError('answer is not a JSON object');
  }
  return value as Record<string, unknown>;
}

/** `object`'s own member `name`, never one it inherits. */
function member(object: Readonly<Record<string, unknown>>, name: string): unknown {
  return Object.hasOwn(object, name) ? object[name] : undefined;
}
