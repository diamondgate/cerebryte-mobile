// The sealed box of the engine's docs/spec/sealed-box.md, matching its SealedBox: a strict parser
// and the binding to the signed object that carries the box. Parsing reads the layout only, so a
// router can see whom a box is for without any key.
import { copyBytes, Reader, Writer } from '../bytes';
import {
  type SignerReference,
  asciiBytes,
  encodeSignerReference,
  isToken,
  SUITE_COMPOSITE_MLDSA65_ECDSA_P256,
  UUID_LENGTH,
} from './signed-object';

/** Why a box was not opened, in the order the checks run; stable, and used as metric labels. */
export const sealedBoxRejectionReasons = [
  /** The box does not parse exactly: version, counts, order, lengths, no trailing bytes. */
  'invalid_sealed_payload',
  'unknown_suite',
  'suite_below_floor',
  /** The opener is not among the box's recipients. */
  'payload_not_for_this_node',
  /** The opener no longer holds the prekey the box names for it. */
  'prekey_not_held',
  /** A wrap or the content did not open under the binding. */
  'payload_unseal_failed',
  /** The plaintext's length or padding is wrong. */
  'invalid_payload',
] as const;

export type SealedBoxRejectionReason = (typeof sealedBoxRejectionReasons)[number];

export class SealedBoxRejection extends Error {
  readonly reason: SealedBoxRejectionReason;

  constructor(reason: SealedBoxRejectionReason, options?: ErrorOptions) {
    super(`sealed box: ${reason}`, options);
    this.name = 'SealedBoxRejection';
    this.reason = reason;
  }
}

/** What a box is for. Part of its binding, so a box made for one purpose never opens as another. */
export type SealPurpose = 'job-payload' | 'enrollment-request' | 'enrollment-response';

/**
 * What a box is bound to: its purpose, and the fleet, header signer and unique id of the signed
 * object that carries it.
 */
export interface SealBinding {
  readonly purpose: SealPurpose;
  /** UUID bytes in RFC 9562 order. */
  readonly fleetId: Uint8Array;
  readonly signer: SignerReference;
  /** UUID bytes in RFC 9562 order. */
  readonly uniqueId: Uint8Array;
}

/** One recipient's entry, in the box's order. */
export interface SealedBoxRecipient {
  /** The recipient's roster id, a token. */
  readonly nodeId: string;
  /** The unique id of the prekey object the content key is wrapped to. */
  readonly prekeyId: Uint8Array;
  readonly encapsulation: Uint8Array;
  readonly wrappedKey: Uint8Array;
}

export interface SealedBox {
  /** The fleet suite the box was sealed under, checked against the roster's minimum when opened. */
  readonly suite: number;
  /** In strictly ascending byte order of node id. */
  readonly recipients: readonly SealedBoxRecipient[];
  /** Nonce, ciphertext and tag. */
  readonly content: Uint8Array;
  /** The bytes from the version through the last recipient: what the content is bound to. */
  readonly header: Uint8Array;
}

export const SEALED_BOX_VERSION = 1;
export const MAX_RECIPIENTS = 16;
export const ENCAPSULATION_LENGTH = 1120;
export const CONTENT_KEY_LENGTH = 32;
export const NONCE_LENGTH = 12;
export const TAG_LENGTH = 16;
export const WRAPPED_KEY_LENGTH = CONTENT_KEY_LENGTH + TAG_LENGTH;
const BUCKET = 1024;

const invalid = () => new SealedBoxRejection('invalid_sealed_payload');

/**
 * Parses strictly, in the engine's order: the version, a recipient count of 1 to 16, each id a
 * token and the ids in strictly ascending byte order, every length within the bytes, and nothing
 * after the content (invalid_sealed_payload). Only then is the suite judged (unknown_suite), and
 * for suite 1 the lengths it fixes: 1120-byte encapsulations, 48-byte wrapped keys, and content of
 * a nonce, a whole number of 1024-byte buckets and a tag. Throws SealedBoxRejection; every field is
 * an independent copy. Anything but a Uint8Array is a TypeError.
 */
export function parseSealedBox(data: Uint8Array): SealedBox {
  const bytes = copyBytes(data, 'sealed box');
  const reader = new Reader(bytes, invalid);
  if (reader.u16() !== SEALED_BOX_VERSION) throw invalid();
  const suite = reader.u16();
  const count = reader.u8();
  if (count < 1 || count > MAX_RECIPIENTS) throw invalid();
  const recipients: SealedBoxRecipient[] = [];
  for (let index = 0; index < count; index++) {
    const id = reader.short();
    if (!isToken(id)) throw invalid();
    const nodeId = String.fromCharCode(...id);
    const prekeyId = reader.bytes(UUID_LENGTH);
    const encapsulation = reader.long();
    const wrappedKey = reader.long();
    // Tokens are ASCII, one code unit per byte, so string order is byte order.
    const previous = recipients.at(-1);
    if (previous && !(previous.nodeId < nodeId)) throw invalid();
    recipients.push({ nodeId, prekeyId, encapsulation, wrappedKey });
  }
  const header = bytes.slice(0, reader.offset);
  const content = reader.long();
  if (!reader.atEnd) throw invalid();
  // The rest of the layout belongs to the suite, so an unknown one is named before its lengths.
  if (suite !== SUITE_COMPOSITE_MLDSA65_ECDSA_P256) throw new SealedBoxRejection('unknown_suite');
  const plaintextLength = content.length - NONCE_LENGTH - TAG_LENGTH;
  if (
    recipients.some(
      (recipient) =>
        recipient.encapsulation.length !== ENCAPSULATION_LENGTH ||
        recipient.wrappedKey.length !== WRAPPED_KEY_LENGTH,
    ) ||
    plaintextLength < BUCKET ||
    plaintextLength % BUCKET !== 0
  ) {
    throw invalid();
  }
  return { suite, recipients, content, header };
}

/**
 * `short("cerebryte/v1/seal/" || purpose) || fleet id || SignerReference || unique id`, or null for
 * a binding that cannot be encoded: an unknown purpose, an id that is not 16 bytes, or a signer
 * reference the signed-object parser would refuse.
 */
export function encodeSealBinding(binding: SealBinding): Uint8Array<ArrayBuffer> | null {
  try {
    const { purpose, fleetId, signer, uniqueId } = binding;
    if (!isSealPurpose(purpose)) return null;
    if (!isUuid(fleetId) || !isUuid(uniqueId)) return null;
    return new Writer()
      .short(asciiBytes(`cerebryte/v1/seal/${purpose}`))
      .bytes(fleetId)
      .bytes(encodeSignerReference(signer))
      .bytes(uniqueId)
      .toBytes();
  } catch {
    return null;
  }
}

/** A switch, not an object lookup, so a name such as toString or __proto__ is no purpose. */
function isSealPurpose(purpose: unknown): purpose is SealPurpose {
  switch (purpose) {
    case 'job-payload':
    case 'enrollment-request':
    case 'enrollment-response':
      return true;
    default:
      return false;
  }
}

function isUuid(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array && value.length === UUID_LENGTH;
}
