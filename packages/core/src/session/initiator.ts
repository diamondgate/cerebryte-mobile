// The initiator's side of the session handshake, from the engine's docs/spec/session.md ("The
// hello", "The accept"), matching its SessionInitiator: it signs a hello with a fresh X-Wing key
// Ki, then checks the responder's accept under its own roster and seals the finish. It takes one
// accept, the first that passes; a refused accept leaves the handshake as it was, so a forged
// accept cannot end it. The service it opens chooses the audience of the hello and the finish and
// the permission it requires of the responder ("Routed sessions"). Every key, hash, signature and
// HPKE context comes from the platform's CryptoProvider.
import { copyBytes, equalBytes } from '../bytes';
import type {
  CryptoProvider,
  DecapsulationKeyPair,
  HpkeRecipientContext,
  HpkeSender,
} from '../crypto/provider';
import { contentHash, isTokenString, parseSignedObject } from '../protocol/signed-object';
import type { SignedObject } from '../protocol/signed-object';
import { signSignedObject } from '../protocol/signed-object-signer';
import { wholeSeconds } from '../protocol/signed-object-verifier';
import { InitiatorSession } from './channel';
import {
  type HandshakeClock,
  type HandshakeClockOffset,
  type HandshakeStart,
  elapsedSince,
  handshakeClockOffset,
  handshakeStart,
} from './clock-offset';
import { sealFrame } from './frame';
import {
  ACCEPT_BODY,
  MAX_AGE_SECONDS,
  decodeHandshakeBody,
  encodeFinishBody,
  encodeHelloBody,
  HANDSHAKE_AUDIENCE,
  HANDSHAKE_LIFETIME,
  HandshakeVerifier,
  i2rInfo,
  isResponderService,
  r2iInfo,
  type ResponderService,
  serviceAudience,
  serviceNotHeld,
  servicePermission,
  SessionRejection,
  sessionIdOf,
  transcriptHash,
} from './handshake';
import { Mutex } from './mutex';
import type { SessionRosterSnapshot } from './roster-port';

/** A party to a session: its roster id and the provider's handle to its identity key. */
export interface SessionIdentity<SigningKey> {
  readonly id: string;
  readonly key: SigningKey;
}

export interface SessionInitiatorOptions<SigningKey, DecapsulationKey> {
  readonly crypto: CryptoProvider<SigningKey, DecapsulationKey>;
  readonly identity: SessionIdentity<SigningKey>;
  /** The responder's roster id, which the hello names. */
  readonly responder: string;
  /** The service the hello opens: coordinator unless given. */
  readonly service?: ResponderService;
  /** The roster the hello is signed under and the accept checked under. */
  readonly roster: SessionRosterSnapshot;
  /**
   * What the hello and finish are issued at and the accept is judged by, and the monotonic clock
   * the handshake is timed on for the clock offset.
   */
  readonly clock: HandshakeClock;
}

/** An accept that passed: the open session, and the finish frame to send. */
export interface AcceptedSession {
  readonly session: InitiatorSession;
  /** The finish frame, the initiator's frame 0, sealed to Kr. */
  readonly finish: Uint8Array;
  /** The accept was checked under a roster accepted under the development key. */
  readonly acceptedUnderDevelopmentKey: boolean;
  /** The responder's clock less the initiator's, as the handshake showed it (time.md, "Sessions"). */
  readonly clockOffset: HandshakeClockOffset;
  /**
   * The session's maximum age the accept stated, in seconds, from 1 to 86,400; null when it stated
   * none. Advisory: the responder ends the session at its own maximum age whatever the initiator
   * does.
   */
  readonly maxAgeSeconds: number | null;
}

/** An accept that passed every check but the encapsulation, which needs Ki. */
interface CheckedAccept {
  readonly acceptHash: Uint8Array;
  /** The accept's issued_at, the responder's clock. */
  readonly issuedAt: bigint;
  readonly maxAgeSeconds: number | null;
  readonly responderKey: Uint8Array;
  readonly encapsulation: Uint8Array;
  readonly acceptedUnderDevelopmentKey: boolean;
}

export class SessionInitiator<SigningKey, DecapsulationKey> {
  readonly responder: string;
  /** The service the hello opens. */
  readonly service: ResponderService;
  readonly #options: SessionInitiatorOptions<SigningKey, DecapsulationKey>;
  readonly #hello: Uint8Array;
  readonly #helloObject: SignedObject;
  readonly #helloHash: Uint8Array;
  readonly #verifier: HandshakeVerifier;
  readonly #mutex = new Mutex();
  readonly #start: HandshakeStart;
  /** Ki, until an accept passes or the handshake is released. */
  #ki: DecapsulationKeyPair<DecapsulationKey> | null;

  private constructor(
    options: SessionInitiatorOptions<SigningKey, DecapsulationKey>,
    hello: Uint8Array,
    helloHash: Uint8Array,
    ki: DecapsulationKeyPair<DecapsulationKey>,
    start: HandshakeStart,
  ) {
    this.responder = options.responder;
    this.service = serviceOf(options);
    this.#start = start;
    this.#options = { ...options, responder: this.responder, service: this.service };
    this.#hello = hello;
    this.#helloObject = parseSignedObject(hello);
    this.#helloHash = helloHash;
    this.#ki = ki;
    this.#verifier = new HandshakeVerifier(
      options.crypto,
      options.roster,
      options.clock,
      options.identity.id,
    );
  }

  /**
   * Makes Ki and signs the hello with the identity key alone, under the roster's version and
   * epoch, for the handshake lifetime, addressed to its service's audience. Throws SessionRejection
   * key_generation_failed or signing_failed, or RangeError for a responder or identity id that is
   * no token, a service there is not, or a roster that resolves the development key.
   *
   * Refuses a service other than the coordinator's with a responder whose roster id is coordinator
   * as responder_not_serving, before anything is made or signed: that hello's audience would be the
   * coordinator's own, so it could not be told from a hello to the coordinator.
   */
  static async create<SigningKey, DecapsulationKey>(
    options: SessionInitiatorOptions<SigningKey, DecapsulationKey>,
  ): Promise<SessionInitiator<SigningKey, DecapsulationKey>> {
    // A copy, so that a caller changing its options object later cannot address the finish to
    // another audience than the hello's.
    options = { ...options };
    checkOptions(options);
    if (serviceOf(options) !== 'coordinator' && options.responder === HANDSHAKE_AUDIENCE) {
      throw new SessionRejection('responder_not_serving');
    }
    const { crypto } = options;
    const start = handshakeStart(options.clock);
    let ki: DecapsulationKeyPair<DecapsulationKey>;
    try {
      ki = await crypto.generateDecapsulationKey();
    } catch (cause) {
      throw new SessionRejection('key_generation_failed', { cause });
    }
    try {
      const hello = await sign(
        options,
        'session-hello',
        encodeHelloBody(options.responder, ki.publicKey),
      );
      return await SessionInitiator.fromSignedHello(hello, ki, options, start);
    } catch (error) {
      await crypto.releaseDecapsulationKey(ki.privateKey).catch(() => undefined);
      throw error;
    }
  }

  /**
   * @internal From a hello already signed with Ki, as the vectors give one, made at `start`: by
   * default, now.
   */
  static async fromSignedHello<SigningKey, DecapsulationKey>(
    hello: Uint8Array,
    ki: DecapsulationKeyPair<DecapsulationKey>,
    options: SessionInitiatorOptions<SigningKey, DecapsulationKey>,
    start: HandshakeStart = handshakeStart(options.clock),
  ): Promise<SessionInitiator<SigningKey, DecapsulationKey>> {
    checkOptions(options);
    const bytes = copyBytes(hello, 'initiator: hello');
    const helloHash = await contentHash(options.crypto, parseSignedObject(bytes));
    return new SessionInitiator(options, bytes, helloHash, ki, start);
  }

  /** The signed hello, to send as it is. */
  get hello(): Uint8Array {
    return new Uint8Array(this.#hello);
  }

  /** The first 16 bytes of the hello's content hash. */
  get sessionId(): Uint8Array {
    return sessionIdOf(this.#helloHash);
  }

  /**
   * Checks `accept` in session.md's order: every signed-object check under the initiator's roster,
   * addressed to the initiator, except replay; no presence signature; signed by the responder the
   * hello named, in the hello's suite; that responder holding the service's permission now; then
   * the body, the hello's hash and Kr; and, with Ki, the encapsulation. Answers the open session
   * and the finish frame, and releases Ki. Throws SessionRejection, changing nothing, for an accept
   * refused; once one has passed, every later accept is pending_ended.
   */
  async accept(accept: Uint8Array): Promise<AcceptedSession> {
    const bytes = copyBytes(accept, 'initiator: accept');
    // The checks that need no Ki run outside the mutex, so junk accepts do not hold it.
    const checked = await this.#check(bytes);
    return this.#mutex.run(async () => {
      const ki = this.#ki;
      if (!ki) throw new SessionRejection('pending_ended');
      const accepted = await this.#open(checked, ki);
      this.#ki = null;
      await this.#options.crypto.releaseDecapsulationKey(ki.privateKey).catch(() => undefined);
      return accepted;
    });
  }

  /**
   * Releases Ki, for a handshake given up before an accept passed; every later accept is then
   * pending_ended. Idempotent.
   */
  release(): Promise<void> {
    return this.#mutex.run(async () => {
      const ki = this.#ki;
      this.#ki = null;
      if (ki) await this.#options.crypto.releaseDecapsulationKey(ki.privateKey);
    });
  }

  async #check(bytes: Uint8Array): Promise<CheckedAccept> {
    const { crypto, roster, clock } = this.#options;
    const checked = await this.#verifier.check(bytes, 'session-accept', 'skip');
    const { header, body } = checked.object;
    if (header.presenceSigner) throw new SessionRejection('signers_not_authorized');
    if (header.signer.kind !== 'roster-key' || header.signer.id !== this.responder) {
      throw new SessionRejection('responder_mismatch');
    }
    if (header.suite !== this.#helloObject.header.suite) {
      throw new SessionRejection('suite_mismatch');
    }
    if (!roster.holds(servicePermission(this.service), this.responder, wholeSeconds(clock.now()))) {
      throw new SessionRejection(serviceNotHeld(this.service));
    }
    // Any other member is advisory, so a later responder can add one. Its bytes are signed and in
    // the accept hash all the same; the signed-object checks above ran before the body was read.
    const fields = decodeHandshakeBody(body, ACCEPT_BODY);
    const maxAge = fields.max_age_seconds;
    if (
      maxAge !== undefined &&
      (maxAge < MAX_AGE_SECONDS.minimum || maxAge > MAX_AGE_SECONDS.maximum)
    ) {
      throw new SessionRejection('malformed_body');
    }
    if (!equalBytes(fields.hello_hash, this.#helloHash)) {
      throw new SessionRejection('transcript_mismatch');
    }
    if ((await crypto.checkEncapsulationKey(fields.public_key)) !== true) {
      throw new SessionRejection('invalid_public_key');
    }
    return {
      acceptHash: await contentHash(crypto, checked.object),
      issuedAt: header.issuedAt,
      maxAgeSeconds: maxAge ?? null,
      responderKey: fields.public_key,
      encapsulation: fields.encapsulation,
      acceptedUnderDevelopmentKey: checked.acceptedUnderDevelopmentKey,
    };
  }

  /**
   * Sets up both contexts, signs the finish and seals it at counter 0. Only inside the mutex. A
   * context set up for an attempt that then fails is released.
   */
  async #open(
    checked: CheckedAccept,
    ki: DecapsulationKeyPair<DecapsulationKey>,
  ): Promise<AcceptedSession> {
    const { crypto } = this.#options;
    const helloHash = this.#helloHash;
    let recipient: HpkeRecipientContext;
    try {
      recipient = await crypto.setupRecipient(
        ki.privateKey,
        checked.encapsulation,
        await r2iInfo(crypto, helloHash, checked.responderKey),
      );
    } catch (cause) {
      throw new SessionRejection('invalid_encapsulation', { cause });
    }
    let sender: HpkeSender | undefined;
    try {
      try {
        sender = await crypto.setupSender(
          checked.responderKey,
          i2rInfo(helloHash, checked.acceptHash),
        );
      } catch (cause) {
        throw new SessionRejection('sealing_failed', { cause });
      }
      const finish = await sign(
        this.#options,
        'session-finish',
        encodeFinishBody(
          await transcriptHash(crypto, helloHash, checked.acceptHash, sender.encapsulation),
        ),
      );
      const sessionId = this.sessionId;
      let frame: Uint8Array | null;
      try {
        frame = await sealFrame(
          sender.context,
          { type: 'finish', sessionId, counter: 0 },
          finish,
          sender.encapsulation,
        );
      } catch (cause) {
        throw new SessionRejection('sealing_failed', { cause });
      }
      if (!frame) throw new SessionRejection('sealing_failed');
      const clockOffset = handshakeClockOffset(
        this.#start.helloAtMilliseconds,
        elapsedSince(this.#start, this.#options.clock),
        checked.issuedAt,
      );
      const session = new InitiatorSession({
        sessionId,
        sender: sender.context,
        recipient,
        sent: 1,
        received: 0,
      });
      return {
        session,
        finish: frame,
        acceptedUnderDevelopmentKey: checked.acceptedUnderDevelopmentKey,
        clockOffset,
        maxAgeSeconds: checked.maxAgeSeconds,
      };
    } catch (error) {
      await Promise.allSettled([recipient.release(), sender?.context.release()]);
      throw error;
    }
  }
}

function checkOptions(options: SessionInitiatorOptions<unknown, unknown>): void {
  if (!isTokenString(options.responder)) throw new RangeError('initiator: responder is no token');
  if (!isResponderService(serviceOf(options))) throw new RangeError('initiator: no such service');
  if (!isTokenString(options.identity.id)) throw new RangeError('initiator: identity is no token');
  if (options.roster.signers.entry({ kind: 'development-key' })) {
    throw new RangeError('initiator: the roster resolves the development key');
  }
}

const serviceOf = (options: SessionInitiatorOptions<unknown, unknown>): ResponderService =>
  options.service ?? 'coordinator';

/**
 * Signs a handshake message by the identity key alone, under the roster's version and epoch, for
 * the handshake lifetime, addressed to the service's audience for the responder: the hello's and
 * the finish's are the same. Any failure is signing_failed.
 */
async function sign(
  options: SessionInitiatorOptions<unknown, unknown>,
  objectType: 'session-hello' | 'session-finish',
  body: Uint8Array,
): Promise<Uint8Array> {
  const { crypto, identity, roster, clock } = options;
  try {
    const issuedAt = wholeSeconds(clock.now());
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
        audience: serviceAudience(serviceOf(options), options.responder),
      },
      body,
      { identity: identity.key },
    );
  } catch (cause) {
    throw new SessionRejection('signing_failed', { cause });
  }
}
