// The sealed box of the engine's docs/spec/sealed-box.md, matching its SealedBox: a strict parser,
// the binding to the signed object that carries the box, sealing and opening. Parsing reads the
// layout only, so a router can see whom a box is for without any key. HPKE, AES-GCM and SHA-256
// go through the platform's CryptoProvider; this module frames bytes, pads and binds.
import { concatBytes, copyBytes, Reader, Writer } from '../bytes';
import type { CryptoProvider } from '../crypto/provider';
import { BUCKET, pad, unpad } from './padding';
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

/** Why a box was not sealed; stable, and used as metric labels. */
export const sealingErrorReasons = [
  'no_recipients',
  'too_many_recipients',
  /** Two prekeys of one node. */
  'duplicate_recipient',
  /** Too large for the content's u32 length. */
  'payload_too_large',
  /** The binding cannot be encoded. */
  'invalid_binding',
  /** A recipient id that is not a token, or a failure of the cryptographic provider. */
  'sealing_failed',
] as const;

export type SealingErrorReason = (typeof sealingErrorReasons)[number];

export class SealingError extends Error {
  readonly reason: SealingErrorReason;

  constructor(reason: SealingErrorReason, options?: ErrorOptions) {
    super(`sealing: ${reason}`, options);
    this.name = 'SealingError';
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

/**
 * A key a box can be sealed to: the recipient's roster id, the id naming the key, and its X-Wing
 * public key. Only a checked key may supply one: a node's prekey that a roster node signed, or in
 * enrollment a key the enrollment checks vouch for.
 */
export interface SealRecipient {
  readonly nodeId: string;
  /** 16 bytes: the unique id of the prekey object. */
  readonly prekeyId: Uint8Array;
  /** The 1216-byte X-Wing public key. */
  readonly publicKey: Uint8Array;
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
/** The largest padded plaintext whose content (nonce, ciphertext, tag) fits a u32 length. */
const MAX_PADDED_PLAINTEXT =
  Math.floor((0xffff_ffff - NONCE_LENGTH - TAG_LENGTH) / BUCKET) * BUCKET;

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

/** The provider methods sealing uses. */
export type SealingCrypto = Pick<
  CryptoProvider<unknown, unknown>,
  'setupSender' | 'aesGcmSeal' | 'sha256' | 'randomBytes'
>;

/** The provider methods opening uses. */
export type OpeningCrypto<DecapsulationKey> = Pick<
  CryptoProvider<unknown, DecapsulationKey>,
  'setupRecipient' | 'aesGcmOpen' | 'sha256'
>;

export interface OpenOptions<DecapsulationKey> {
  /** The opener's roster id. */
  readonly recipient: string;
  readonly binding: SealBinding;
  /** The roster's minimum suite. */
  readonly minimumSuite: number;
  /** The private prekey held for a 16-byte prekey id, or null when none is held. */
  privateKey(prekeyId: Uint8Array): DecapsulationKey | null | Promise<DecapsulationKey | null>;
}

/**
 * Seals `payload` to each recipient under `binding`: one fresh content key encrypts the padded
 * payload once, and each recipient gets that key wrapped to its X-Wing key with HPKE, under
 * `binding || short(node id) || prekey id` as info and associated data. Recipients may come in any
 * order; the box lists them in ascending byte order of id. Throws SealingError in the engine's
 * order, sealing nothing; and TypeError or RangeError for arguments of the wrong type or a prekey
 * id that is not 16 bytes.
 *
 * The content key is random bytes on the JavaScript heap. It is zeroed once used, but the engine
 * may have copied it before then, which a native provider holding the key itself would avoid.
 */
export async function sealBox(
  crypto: SealingCrypto,
  payload: Uint8Array,
  recipients: readonly SealRecipient[],
  binding: SealBinding,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!Array.isArray(recipients)) throw new TypeError('sealing: recipients is not an array');
  const entries = recipients.map(checkedRecipient);
  const plaintext = pad(payload, MAX_PADDED_PLAINTEXT);
  if (!plaintext) throw new SealingError('payload_too_large');
  try {
    if (entries.length === 0) throw new SealingError('no_recipients');
    if (entries.length > MAX_RECIPIENTS) throw new SealingError('too_many_recipients');
    // Tokens are ASCII, one code unit per byte, so string order is byte order.
    const sorted = entries.sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
    if (sorted.some((entry, index) => index > 0 && sorted[index - 1]?.nodeId === entry.nodeId)) {
      throw new SealingError('duplicate_recipient');
    }
    if (!sorted.every((entry) => isToken(Array.from(entry.nodeId, (c) => c.charCodeAt(0))))) {
      throw new SealingError('sealing_failed');
    }
    const encodedBinding = encodeSealBinding(binding);
    if (!encodedBinding) throw new SealingError('invalid_binding');
    return await sealPadded(crypto, plaintext, sorted, encodedBinding);
  } finally {
    plaintext.fill(0);
  }
}

/** A copy of a recipient, checked for type and the prekey id's length. */
function checkedRecipient(recipient: SealRecipient): SealRecipient {
  if (typeof recipient !== 'object' || recipient === null) {
    throw new TypeError('sealing: a recipient is not an object');
  }
  if (typeof recipient.nodeId !== 'string') throw new TypeError('sealing: node id is not a string');
  const prekeyId = copyBytes(recipient.prekeyId, 'sealing: prekey id');
  if (prekeyId.length !== UUID_LENGTH) throw new RangeError('sealing: prekey id is not 16 bytes');
  return {
    nodeId: recipient.nodeId,
    prekeyId,
    publicKey: copyBytes(recipient.publicKey, 'sealing: public key'),
  };
}

async function sealPadded(
  crypto: SealingCrypto,
  plaintext: Uint8Array,
  recipients: readonly SealRecipient[],
  encodedBinding: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  let contentKey: Uint8Array | undefined;
  try {
    contentKey = await crypto.randomBytes(CONTENT_KEY_LENGTH);
    const header = new Writer()
      .u16(SEALED_BOX_VERSION)
      .u16(SUITE_COMPOSITE_MLDSA65_ECDSA_P256)
      .u8(recipients.length);
    for (const recipient of recipients) {
      const id = asciiBytes(recipient.nodeId);
      const context = wrapContext(encodedBinding, id, recipient.prekeyId);
      const sender = await crypto.setupSender(recipient.publicKey, context);
      let wrappedKey: Uint8Array;
      try {
        wrappedKey = await sender.context.seal(context, contentKey);
      } finally {
        await sender.context.release();
      }
      if (
        sender.encapsulation.length !== ENCAPSULATION_LENGTH ||
        wrappedKey.length !== WRAPPED_KEY_LENGTH
      ) {
        throw new RangeError('sealing: the provider returned the wrong lengths');
      }
      header.short(id).bytes(recipient.prekeyId).long(sender.encapsulation).long(wrappedKey);
    }
    const encodedHeader = header.toBytes();
    const nonce = await crypto.randomBytes(NONCE_LENGTH);
    const ciphertext = await crypto.aesGcmSeal(
      contentKey,
      nonce,
      plaintext,
      concatBytes(encodedBinding, await crypto.sha256(encodedHeader)),
    );
    if (nonce.length !== NONCE_LENGTH || ciphertext.length !== plaintext.length + TAG_LENGTH) {
      throw new RangeError('sealing: the provider returned the wrong lengths');
    }
    return new Writer().bytes(encodedHeader).long(concatBytes(nonce, ciphertext)).toBytes();
  } catch (error) {
    throw new SealingError('sealing_failed', { cause: error });
  } finally {
    contentKey?.fill(0);
  }
}

/**
 * Opens the box as `options.recipient`, checking in the engine's order: it parses
 * (invalid_sealed_payload, unknown_suite), its suite meets the floor, the opener is a recipient,
 * the opener holds the prekey named for it, the wrap and then the content open under the binding
 * (payload_unseal_failed), and the padding is right (invalid_payload). Throws SealedBoxRejection;
 * TypeError or RangeError for options of the wrong type or range.
 */
export async function openSealedBox<DecapsulationKey>(
  crypto: OpeningCrypto<DecapsulationKey>,
  data: Uint8Array,
  options: OpenOptions<DecapsulationKey>,
): Promise<Uint8Array<ArrayBuffer>> {
  const { recipient, binding, minimumSuite } = options;
  if (typeof recipient !== 'string') throw new TypeError('opening: recipient is not a string');
  if (typeof minimumSuite !== 'number') {
    throw new TypeError('opening: minimum suite is not a number');
  }
  if (!Number.isInteger(minimumSuite) || minimumSuite < 0 || minimumSuite > 0xffff) {
    throw new RangeError('opening: minimum suite is not a u16');
  }
  if (typeof options.privateKey !== 'function') {
    throw new TypeError('opening: privateKey is not a function');
  }

  const box = parseSealedBox(data);
  if (box.suite < minimumSuite) throw new SealedBoxRejection('suite_below_floor');
  const entry = box.recipients.find((candidate) => candidate.nodeId === recipient);
  if (!entry) throw new SealedBoxRejection('payload_not_for_this_node');
  const key = await options.privateKey(new Uint8Array(entry.prekeyId));
  if (key === null || key === undefined) throw new SealedBoxRejection('prekey_not_held');
  const encodedBinding = encodeSealBinding(binding);
  if (!encodedBinding) throw new SealedBoxRejection('payload_unseal_failed');

  let plaintext: Uint8Array;
  try {
    const context = wrapContext(encodedBinding, asciiBytes(entry.nodeId), entry.prekeyId);
    const contentKey = await unwrap(crypto, key, entry, context);
    try {
      plaintext = await crypto.aesGcmOpen(
        contentKey,
        box.content.subarray(0, NONCE_LENGTH),
        box.content.subarray(NONCE_LENGTH),
        concatBytes(encodedBinding, await crypto.sha256(box.header)),
      );
    } finally {
      contentKey.fill(0);
    }
  } catch (error) {
    throw new SealedBoxRejection('payload_unseal_failed', { cause: error });
  }
  const payload = unpad(plaintext);
  plaintext.fill(0);
  if (!payload) throw new SealedBoxRejection('invalid_payload');
  return payload;
}

/** The content key wrapped for `entry`; the HPKE context is released whatever happens. */
async function unwrap<DecapsulationKey>(
  crypto: OpeningCrypto<DecapsulationKey>,
  key: DecapsulationKey,
  entry: SealedBoxRecipient,
  context: Uint8Array,
): Promise<Uint8Array> {
  const recipient = await crypto.setupRecipient(key, entry.encapsulation, context);
  try {
    const contentKey = await recipient.open(context, entry.wrappedKey);
    if (!contentKey) throw new Error('opening: the wrapped key does not open');
    if (contentKey.length !== CONTENT_KEY_LENGTH) {
      contentKey.fill(0);
      throw new Error('opening: the wrapped key is not 32 bytes');
    }
    return contentKey;
  } finally {
    await recipient.release();
  }
}

/** `binding || short(node id) || prekey id`: HPKE's info and associated data for one wrap. */
function wrapContext(
  encodedBinding: Uint8Array,
  nodeId: Uint8Array,
  prekeyId: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return new Writer().bytes(encodedBinding).short(nodeId).bytes(prekeyId).toBytes();
}
