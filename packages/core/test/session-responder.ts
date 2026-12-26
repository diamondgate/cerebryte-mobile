// The responder's side of the session handshake, test-only, from the engine's docs/spec/session.md
// ("The hello", "The finish"), matching its SessionResponder and PendingSession: it checks the
// vectors' hellos and finishes, and answers the session client's tests as the coordinator would.
// The app is never a responder, so none of this is in the core.
import { equalBytes, toBase64 } from '../src/bytes';
import type {
  CryptoProvider,
  DecapsulationKeyPair,
  HpkeRecipientContext,
  HpkeSenderContext,
} from '../src/crypto/provider';
import { contentHash, parseSignedObject } from '../src/protocol/signed-object';
import { signSignedObject } from '../src/protocol/signed-object-signer';
import {
  type ReplayStore,
  type VerifierClock,
  wholeSeconds,
} from '../src/protocol/signed-object-verifier';
import { ResponderSession } from '../src/session/channel';
import { type Frame, FrameRejection, openFrame, parseFrame } from '../src/session/frame';
import {
  asSessionRejection,
  decodeHandshakeBody,
  FINISH_BODY,
  HANDSHAKE_AUDIENCE,
  HANDSHAKE_LIFETIME,
  HandshakeVerifier,
  HELLO_BODY,
  i2rInfo,
  r2iInfo,
  SessionRejection,
  sessionIdOf,
  transcriptHash,
} from '../src/session/handshake';
import type { SessionIdentity } from '../src/session/initiator';
import type { SessionRosterSnapshot } from '../src/session/roster-port';

type Crypto = CryptoProvider<unknown, unknown>;

export interface ResponderOptions {
  readonly crypto: Crypto;
  readonly identity: SessionIdentity<unknown>;
  readonly roster: SessionRosterSnapshot;
  readonly clock: VerifierClock;
  readonly replayStore: ReplayStore;
}

/** Members the accept's body carries beside its three, for tests of the initiator's rule. */
export type AcceptExtras = Record<string, unknown>;

export class SessionResponder {
  readonly #options: ResponderOptions;
  readonly #verifier: HandshakeVerifier;

  constructor(options: ResponderOptions) {
    this.#options = options;
    this.#verifier = new HandshakeVerifier(
      options.crypto,
      options.roster,
      options.clock,
      HANDSHAKE_AUDIENCE,
      options.replayStore,
    );
  }

  /**
   * Checks `hello` in session.md's order: every signed-object check, replay included, under the
   * responder's roster to the coordinator; a roster identity's key alone; exactly its two members;
   * this responder; Ki. Records it, and only then makes Kr and signs the accept.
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
      verifier: new HandshakeVerifier(crypto, roster, this.#options.clock, HANDSHAKE_AUDIENCE),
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
  /** Checks the finish under the roster the hello was checked under, to the coordinator. */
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
