// The signed three-message handshake that opens a session, from the engine's docs/spec/session.md
// ("Handshake", "Contexts", "Transcript"), matching its SessionHandshake and Transcript: the
// audience and lifetime, the three bodies, the HPKE info strings, the transcript hash and the
// session id, and why a handshake is refused. Hashes are content hashes, never over signature
// bytes, and every hash goes through the platform's CryptoProvider.
import { concatBytes, toBase64, Writer } from '../bytes';
import type { CryptoProvider } from '../crypto/provider';
import {
  isTokenString,
  SignedObjectRejection,
  signedObjectRejectionReasons,
} from '../protocol/signed-object';
import {
  type CheckedObject,
  type ReplayStore,
  type VerifierClock,
  type VerifierCrypto,
  checkSignedObject,
  SignedObjectVerifier,
} from '../protocol/signed-object-verifier';
import {
  type BodySchema,
  type DecodedBody,
  type MemberKind,
  decodeBody,
  StrictJsonBodyRejection,
  strictJsonBodyReasons,
} from '../protocol/strict-json';
import { frameRejectionReasons, SESSION_ID_LENGTH } from './frame';
import type { ResponderPermission, SessionRosterSnapshot } from './roster-port';

/**
 * The audience of a hello and a finish in a session with the coordinator; a routed session's is its
 * responder's roster id (ResponderService). An accept is addressed to the initiator's roster id.
 */
export const HANDSHAKE_AUDIENCE = 'coordinator';
/** The longest each handshake message may live, in seconds, and the lifetime each is signed with. */
export const HANDSHAKE_LIFETIME = 120n;
/** The verifier's maximum lifetimes for the three handshake types. */
export const HANDSHAKE_MAXIMUM_LIFETIMES: readonly (readonly [string, bigint])[] = [
  ['session-hello', HANDSHAKE_LIFETIME],
  ['session-accept', HANDSHAKE_LIFETIME],
  ['session-finish', HANDSHAKE_LIFETIME],
];

/**
 * Why a handshake was refused or could not be made, as the engine's SessionRejection: a signed-object
 * reason, a body reason, a finish frame's reason, or one of the handshake's own. Stable, and used as
 * metric labels.
 */
export const sessionRejectionReasons = [
  ...signedObjectRejectionReasons,
  /** Not signed by one roster identity's identity key alone: a presence signature, or another signer. */
  'signers_not_authorized',
  ...strictJsonBodyReasons,
  /** The hello names another responder, or the accept is signed by another than the one named. */
  'responder_mismatch',
  /**
   * The accept's signer does not hold node.route in the initiator's roster now, for a session with
   * the coordinator.
   */
  'responder_not_routing',
  /**
   * The accept's signer does not hold the serving permission of the service the initiator opened,
   * node.model.serve for model, in the initiator's roster now. An initiator also refuses to open a
   * routed service with a responder whose roster id is coordinator, before signing a hello: that
   * hello's audience would be the coordinator's own.
   */
  'responder_not_serving',
  /** The finish is signed by another than the hello's signer. */
  'initiator_mismatch',
  /** The accept carries another suite than the hello. */
  'suite_mismatch',
  /** The accept names another hello, or the finish another transcript. */
  'transcript_mismatch',
  /** Ki or Kr is not an X-Wing public key HPKE will encapsulate to. */
  'invalid_public_key',
  /** HPKE refused an encapsulation. */
  'invalid_encapsulation',
  ...frameRejectionReasons,
  /** The pending session already took a frame, or the initiator already took an accept. */
  'pending_ended',
  'key_generation_failed',
  'signing_failed',
  'sealing_failed',
] as const;

export type SessionRejectionReason = (typeof sessionRejectionReasons)[number];

/**
 * The services a session is opened with (session.md, "Routed sessions"), as the engine's
 * ResponderService. Nothing on the wire names one: it chooses the audience of the hello and the
 * finish, and the permission the initiator requires of the accept's signer.
 */
export const responderServices = ['coordinator', 'model'] as const;

export type ResponderService = (typeof responderServices)[number];

const SERVICES = {
  /** The coordinator's own sessions: audience coordinator, and a responder holding node.route. */
  coordinator: { permission: 'node.route', notHeld: 'responder_not_routing' },
  /** A model gateway's: audience its roster id, and a responder holding node.model.serve. */
  model: { permission: 'node.model.serve', notHeld: 'responder_not_serving' },
} as const satisfies Record<
  ResponderService,
  { permission: ResponderPermission; notHeld: SessionRejectionReason }
>;

export function isResponderService(value: unknown): value is ResponderService {
  return responderServices.some((service) => service === value);
}

/** What the initiator requires the responder of `service` to hold. */
export function servicePermission(service: ResponderService): ResponderPermission {
  return SERVICES[service].permission;
}

/** The refusal of an accept whose signer does not hold servicePermission(service). */
export function serviceNotHeld(service: ResponderService): SessionRejectionReason {
  return SERVICES[service].notHeld;
}

/** The audience of a hello and a finish of `service` for `responder`. */
export function serviceAudience(service: ResponderService, responder: string): string {
  return service === 'coordinator' ? HANDSHAKE_AUDIENCE : responder;
}

export class SessionRejection extends Error {
  readonly reason: SessionRejectionReason;

  constructor(reason: SessionRejectionReason, options?: ErrorOptions) {
    super(`session handshake: ${reason}`, options);
    this.name = 'SessionRejection';
    this.reason = reason;
  }
}

/** A hello's body: the responder's roster id and Ki, the initiator's fresh X-Wing public key. */
export const HELLO_BODY = {
  required: { responder: 'string', public_key: 'bytes' },
  unknown: 'refused',
} as const satisfies BodySchema<Record<string, 'string' | 'bytes'>>;

/**
 * An accept's body: the hello's content hash, Kr, the encapsulation to Ki, and the session's
 * maximum age when the responder states one. Any other member is advisory and ignored (session.md,
 * "The accept").
 */
export const ACCEPT_BODY = {
  required: { hello_hash: 'bytes', public_key: 'bytes', encapsulation: 'bytes' },
  optional: { max_age_seconds: 'integer' },
  unknown: 'ignored',
} as const satisfies BodySchema<Record<string, MemberKind>, Record<string, MemberKind>>;

/** What an accept's max_age_seconds may be, when present: anything else is malformed_body. */
export const MAX_AGE_SECONDS = { minimum: 1, maximum: 86_400 } as const;

/** A finish's body: the transcript hash. */
export const FINISH_BODY = {
  required: { transcript_hash: 'bytes' },
  unknown: 'refused',
} as const satisfies BodySchema<Record<string, 'string' | 'bytes'>>;

/** decodeBody, its refusals as SessionRejection. */
export function decodeHandshakeBody<
  Required extends Record<string, MemberKind>,
  Optional extends Record<string, MemberKind> = Record<never, MemberKind>,
>(body: Uint8Array, schema: BodySchema<Required, Optional>): DecodedBody<Required, Optional> {
  try {
    return decodeBody(body, schema);
  } catch (error) {
    if (!(error instanceof StrictJsonBodyRejection)) throw error;
    throw new SessionRejection(error.reason, { cause: error });
  }
}

/** The hello's body, as JSON with Ki in base64. Throws RangeError unless `responder` is a token. */
export function encodeHelloBody(responder: string, publicKey: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!isTokenString(responder)) throw new RangeError('hello body: the responder is not a token');
  return jsonBytes({ responder, public_key: toBase64(publicKey) });
}

/** The finish's body, as JSON with the hash in base64. */
export function encodeFinishBody(transcriptHash: Uint8Array): Uint8Array<ArrayBuffer> {
  return jsonBytes({ transcript_hash: toBase64(transcriptHash) });
}

/** Every value is a token or base64, so the JSON text is ASCII, one byte a character. */
function jsonBytes(members: Record<string, string>): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(JSON.stringify(members), (c) => c.charCodeAt(0));
}

const R2I_LABEL = 'cerebryte/v1/session/r2i';
const I2R_LABEL = 'cerebryte/v1/session/i2r';
const label = (text: string) => new Writer().short(Uint8Array.from(text, (c) => c.charCodeAt(0)));

/** The responder-to-initiator context's info: `short(label) || hello hash || SHA-256(Kr)`. */
export async function r2iInfo(
  crypto: Pick<CryptoProvider<unknown, unknown>, 'sha256'>,
  helloHash: Uint8Array,
  responderKey: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  return label(R2I_LABEL)
    .bytes(helloHash)
    .bytes(await crypto.sha256(responderKey))
    .toBytes();
}

/** The initiator-to-responder context's info: `short(label) || hello hash || accept hash`. */
export function i2rInfo(helloHash: Uint8Array, acceptHash: Uint8Array): Uint8Array<ArrayBuffer> {
  return label(I2R_LABEL).bytes(helloHash).bytes(acceptHash).toBytes();
}

/**
 * The finish's transcript hash, `SHA-256(hello hash || accept hash || SHA-256(encapsulation))`,
 * where the encapsulation is the finish frame's, which sets up the initiator-to-responder context.
 */
export async function transcriptHash(
  crypto: Pick<CryptoProvider<unknown, unknown>, 'sha256'>,
  helloHash: Uint8Array,
  acceptHash: Uint8Array,
  encapsulation: Uint8Array,
): Promise<Uint8Array> {
  return crypto.sha256(concatBytes(helloHash, acceptHash, await crypto.sha256(encapsulation)));
}

/**
 * The session id: the first 16 bytes of the hello's content hash, opaque, not a UUID. Its one text
 * form is its 32 lowercase hex digits, as toHex writes it.
 */
export function sessionIdOf(helloHash: Uint8Array): Uint8Array<ArrayBuffer> {
  if (helloHash.length !== 32) throw new RangeError('session id: the hello hash is not 32 bytes');
  return new Uint8Array(helloHash.subarray(0, SESSION_ID_LENGTH));
}

/** A replay store for checks that skip replay, which never read it: any call fails closed. */
const NO_REPLAY_STORE: ReplayStore = {
  contains: () => Promise.reject(new Error('handshake: this check reads no replay store')),
  insert: () => Promise.reject(new Error('handshake: this check records nothing')),
};

/**
 * Checks handshake messages against one party's roster with every check of signed-object.md, as
 * the engine's HandshakeVerifier: the roster's fleet and suite floor, the handshake's lifetimes,
 * and an epoch floor of the roster's own epoch.
 */
export class HandshakeVerifier {
  readonly verifier: SignedObjectVerifier;
  readonly #roster: SessionRosterSnapshot;

  /** `replayStore` only for the hello, which is recorded; the accept and the finish are not. */
  constructor(
    crypto: VerifierCrypto,
    roster: SessionRosterSnapshot,
    clock: VerifierClock,
    audience: string,
    replayStore: ReplayStore = NO_REPLAY_STORE,
  ) {
    this.#roster = roster;
    this.verifier = new SignedObjectVerifier(
      crypto,
      {
        fleetId: roster.fleetId,
        audiences: [audience],
        minimumSuite: roster.minimumSuite,
        maximumLifetimes: HANDSHAKE_MAXIMUM_LIFETIMES,
      },
      clock,
      replayStore,
    );
  }

  /**
   * Every signed-object check of `encoded` as `objectType`, replay included when asked; a refusal
   * is a SessionRejection of the signed-object reason.
   */
  async check(
    encoded: Uint8Array,
    objectType: 'session-hello' | 'session-accept' | 'session-finish',
    replay: 'check' | 'skip',
  ): Promise<CheckedObject> {
    const { epoch, highestEpochSeen } = this.#roster;
    try {
      return await checkSignedObject(
        this.verifier,
        encoded,
        {
          expectedObjectType: objectType,
          signers: this.#roster.signers,
          highestEpochSeen: highestEpochSeen > epoch ? highestEpochSeen : epoch,
        },
        { replay, allowOwnVerifierType: true },
      );
    } catch (error) {
      throw asSessionRejection(error);
    }
  }
}

/** A SignedObjectRejection as the SessionRejection of its reason; anything else as it is. */
export function asSessionRejection(error: unknown): unknown {
  return error instanceof SignedObjectRejection
    ? new SessionRejection(error.reason, { cause: error })
    : error;
}
