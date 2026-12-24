// The signed-object framing of the engine's docs/spec/signed-object.md (protocol 1.0, suite 1),
// matching its SignedObject: a strict parser, its exact inverse for signing, the signature context
// and the content hash. Parsing checks structure only; nothing in an object is trustworthy before
// SignedObjectVerifier accepts it.
import { concatBytes, copyBytes, Reader } from '../bytes';
import type { CryptoProvider } from '../crypto/provider';

/** Stable rejection reasons, in the order the verifier checks them; used as metric labels. */
export const signedObjectRejectionReasons = [
  // Step 1: structure, floors and signatures.
  'malformed',
  'protocol_version_below_floor',
  'unsupported_protocol_version',
  'signer_list_mismatch',
  'unknown_suite',
  'suite_below_floor',
  'unexpected_object_type',
  'presence_signer_mismatch',
  'unsupported_signer_reference',
  'development_signer_not_accepted',
  'unknown_signer',
  'invalid_signature',
  'body_digest_mismatch',
  // Step 2: freshness.
  'wrong_fleet',
  'wrong_audience',
  'stale_epoch',
  'lifetime_too_long',
  'not_yet_valid',
  'expired',
  'replayed',
  'replay_store_unavailable',
  // Step 3: the signer in the verifier's roster. roster_stale can also come from step 1.
  'roster_stale',
  'signer_not_active',
  'signer_expired',
  // Commit.
  'checked_by_another_verifier',
] as const;

export type SignedObjectRejectionReason = (typeof signedObjectRejectionReasons)[number];

export class SignedObjectRejection extends Error {
  readonly reason: SignedObjectRejectionReason;

  constructor(reason: SignedObjectRejectionReason, options?: ErrorOptions) {
    super(`signed object: ${reason}`, options);
    this.name = 'SignedObjectRejection';
    this.reason = reason;
  }
}

export interface ProtocolVersion {
  readonly major: number;
  readonly minor: number;
}

export type SignerReference =
  /** A roster identity, by its id; the signature role picks its identity or presence key. */
  | { readonly kind: 'roster-key'; readonly id: string }
  /** SHA-256 of a session certificate. Reserved: verifiers refuse it. */
  | { readonly kind: 'session-certificate'; readonly certificateHash: Uint8Array }
  /** The development key, resolved only by a directory in development mode. */
  | { readonly kind: 'development-key' };

export type SignatureRole = 'identity' | 'presence';

export interface SignatureLabel {
  readonly signer: SignerReference;
  readonly role: SignatureRole;
}

export interface SignatureSlot extends SignatureLabel {
  /** RFC 10073 composite signature. Malleable: never an identifier. */
  readonly signature: Uint8Array;
}

export interface SignedObjectHeader {
  readonly protocolVersion: ProtocolVersion;
  readonly suite: number;
  readonly objectType: string;
  /** UUID bytes in RFC 9562 order. */
  readonly fleetId: Uint8Array;
  /** 128 random bits; with the header signer, the object's identity and replay key. */
  readonly uniqueId: Uint8Array;
  /** Unix seconds, i64. */
  readonly issuedAt: bigint;
  /** Unix seconds, i64; greater than issuedAt. */
  readonly expiresAt: bigint;
  /** u64. */
  readonly epoch: bigint;
  /** u64: the roster the signer's authority comes from. */
  readonly rosterVersion: bigint;
  /** Makes the first signature, with its identity key: the object's author. */
  readonly signer: SignerReference;
  /** Makes the second signature, if any, with its presence key. */
  readonly presenceSigner: SignerReference | null;
  readonly audience: string;
}

export interface SignedObject {
  readonly header: SignedObjectHeader;
  /** The protected header exactly as received; signatures cover these bytes. */
  readonly encodedHeader: Uint8Array;
  /** SHA-256(salt || body), as carried; the verifier checks it. */
  readonly bodyDigest: Uint8Array;
  readonly salt: Uint8Array;
  readonly body: Uint8Array;
  readonly signatures: readonly SignatureSlot[];
}

/** RFC 10073 MLDSA65-ECDSA-P256-SHA512: the only suite this core signs and verifies. */
export const SUITE_COMPOSITE_MLDSA65_ECDSA_P256 = 1;
export const CURRENT_PROTOCOL_VERSION: ProtocolVersion = { major: 1, minor: 0 };
/** Verifiers accept the current and the previous minor version. */
const OLDEST_ACCEPTED_VERSION: ProtocolVersion = {
  major: CURRENT_PROTOCOL_VERSION.major,
  minor: Math.max(0, CURRENT_PROTOCOL_VERSION.minor - 1),
};

export const DIGEST_LENGTH = 32;
export const SALT_LENGTH = 32;
export const UUID_LENGTH = 16;
const CERTIFICATE_HASH_LENGTH = 32;
const MAX_SIGNATURES = 2;
/** RFC 10073 carries len(ctx) in one byte. */
const MAX_CONTEXT_LENGTH = 255;
const MAX_TOKEN_LENGTH = 255;
const UINT16_MAX = 0xffff;
const UINT32_MAX = 0xffff_ffff;
export const INT64_MIN = -(2n ** 63n);
export const INT64_MAX = 2n ** 63n - 1n;
export const UINT64_MAX = 2n ** 64n - 1n;
const ROLES: Readonly<Record<number, SignatureRole>> = { 1: 'identity', 2: 'presence' };
const SIGNER_KINDS = { rosterKey: 1, sessionCertificate: 2, developmentKey: 3 } as const;

const malformed = () => new SignedObjectRejection('malformed');

/**
 * Parses strictly: exact lengths, no trailing bytes, known enumerations, a supported protocol
 * version, and signature slots exactly as the protected header lists them. Throws
 * SignedObjectRejection, in the engine's order: framing (malformed), version floor, newer version,
 * rest of the header (malformed), then signer_list_mismatch. Every field is an independent copy.
 * Anything but a Uint8Array is a TypeError: `new Uint8Array` would wrap an ArrayBuffer, not copy it.
 */
export function parseSignedObject(data: Uint8Array): SignedObject {
  const reader = new Reader(copyBytes(data, 'signed object'), malformed);
  const encodedHeader = reader.long();
  const bodyDigest = reader.bytes(DIGEST_LENGTH);
  const section = reader.long();
  if (section.length < SALT_LENGTH) throw malformed();
  const count = reader.u8();
  if (count < 1 || count > MAX_SIGNATURES) throw malformed();
  const signatures: SignatureSlot[] = [];
  for (let index = 0; index < count; index++) {
    const label = readLabel(reader);
    signatures.push({ ...label, signature: reader.long() });
  }
  if (!reader.atEnd) throw malformed();

  const header = parseHeader(encodedHeader);
  if (!sameLabels(signatures, signerList(header))) {
    throw new SignedObjectRejection('signer_list_mismatch');
  }
  return {
    header,
    encodedHeader,
    bodyDigest,
    salt: section.slice(0, SALT_LENGTH),
    body: section.slice(SALT_LENGTH),
    signatures,
  };
}

/**
 * The protected header's wire bytes: the inverse of the parser, which reads them back as `header`.
 * Throws TypeError or RangeError, encoding nothing, for a header the parser would refuse.
 */
export function encodeHeader(header: SignedObjectHeader): Uint8Array<ArrayBuffer> {
  const { protocolVersion } = header;
  const major = u16(protocolVersion.major, 'header: protocol version major');
  const minor = u16(protocolVersion.minor, 'header: protocol version minor');
  if (
    compareVersions(protocolVersion, OLDEST_ACCEPTED_VERSION) < 0 ||
    compareVersions(protocolVersion, CURRENT_PROTOCOL_VERSION) > 0
  ) {
    throw new RangeError('header: protocol version is not one verifiers accept');
  }
  const objectType = tokenBytes(header.objectType, 'header: object type');
  if (contextFor(CURRENT_PROTOCOL_VERSION.major, header.objectType).length > MAX_CONTEXT_LENGTH) {
    throw new RangeError('header: object type makes the signature context longer than 255 bytes');
  }
  const issuedAt = bigIntIn(header.issuedAt, INT64_MIN, INT64_MAX, 'header: issued-at');
  const expiresAt = bigIntIn(header.expiresAt, INT64_MIN, INT64_MAX, 'header: expiry');
  if (expiresAt <= issuedAt) throw new RangeError('header: expiry is not after issued-at');
  const labels = signerList(header);
  return concatBytes(
    major,
    minor,
    u16(header.suite, 'header: suite'),
    short(objectType),
    fixedBytes(header.fleetId, UUID_LENGTH, 'header: fleet id'),
    fixedBytes(header.uniqueId, UUID_LENGTH, 'header: unique id'),
    bigEndian(issuedAt, 8),
    bigEndian(expiresAt, 8),
    bigEndian(bigIntIn(header.epoch, 0n, UINT64_MAX, 'header: epoch'), 8),
    bigEndian(bigIntIn(header.rosterVersion, 0n, UINT64_MAX, 'header: roster version'), 8),
    Uint8Array.of(labels.length),
    ...labels.map(encodeLabel),
    short(tokenBytes(header.audience, 'header: audience')),
  );
}

/**
 * The wire bytes of an object: the inverse of the parser's framing. The header is taken as encoded,
 * and the slots in the order given, so the parser refuses them unless they match its signer list.
 * Throws TypeError or RangeError, encoding nothing, for fields of the wrong type or length.
 */
export function encodeSignedObject(object: Omit<SignedObject, 'header'>): Uint8Array<ArrayBuffer> {
  const { signatures } = object;
  if (signatures.length < 1 || signatures.length > MAX_SIGNATURES) {
    throw new RangeError('signed object: not 1 or 2 signatures');
  }
  return concatBytes(
    long(copyBytes(object.encodedHeader, 'signed object: header')),
    fixedBytes(object.bodyDigest, DIGEST_LENGTH, 'signed object: body digest'),
    long(
      concatBytes(
        fixedBytes(object.salt, SALT_LENGTH, 'signed object: salt'),
        copyBytes(object.body, 'signed object: body'),
      ),
    ),
    Uint8Array.of(signatures.length),
    ...signatures.flatMap((slot) => [
      encodeLabel(slot),
      long(copyBytes(slot.signature, 'signed object: signature')),
    ]),
  );
}

/** "cerebryte/v<major>/object/<objectType>": the context every signature of the object is bound to. */
export function signatureContext(
  header: Pick<SignedObjectHeader, 'protocolVersion' | 'objectType'>,
): string {
  return contextFor(header.protocolVersion.major, header.objectType);
}

/** M = ProtectedHeader || BodyDigest: the bytes every signature covers. */
export function signatureInput(
  object: Pick<SignedObject, 'encodedHeader' | 'bodyDigest'>,
): Uint8Array<ArrayBuffer> {
  return concatBytes(object.encodedHeader, object.bodyDigest);
}

/**
 * SHA-256(ProtectedHeader || BodyDigest), for chaining and addressing. It never covers signatures,
 * so a mirrored or recombined signature leaves it unchanged.
 */
export async function contentHash(
  crypto: Pick<CryptoProvider<unknown, unknown>, 'sha256'>,
  object: SignedObject,
): Promise<Uint8Array> {
  return crypto.sha256(signatureInput(object));
}

/** The header's signature slots, in order: the identity label, then the presence label if any. */
function signerList(header: SignedObjectHeader): SignatureLabel[] {
  const labels: SignatureLabel[] = [{ signer: header.signer, role: 'identity' }];
  if (header.presenceSigner) labels.push({ signer: header.presenceSigner, role: 'presence' });
  return labels;
}

export function sameSignerReference(a: SignerReference, b: SignerReference): boolean {
  switch (a.kind) {
    case 'roster-key':
      return b.kind === 'roster-key' && a.id === b.id;
    case 'session-certificate':
      return b.kind === 'session-certificate' && sameBytes(a.certificateHash, b.certificateHash);
    case 'development-key':
      return b.kind === 'development-key';
  }
}

/**
 * The reference's wire encoding, also a stable, self-delimiting storage key. Throws TypeError or
 * RangeError for a reference the parser would refuse.
 */
export function encodeSignerReference(reference: SignerReference): Uint8Array<ArrayBuffer> {
  switch (reference.kind) {
    case 'roster-key':
      return concatBytes(
        Uint8Array.of(SIGNER_KINDS.rosterKey),
        short(tokenBytes(reference.id, 'signer reference: id')),
      );
    case 'session-certificate':
      return concatBytes(
        Uint8Array.of(SIGNER_KINDS.sessionCertificate),
        fixedBytes(
          reference.certificateHash,
          CERTIFICATE_HASH_LENGTH,
          'signer reference: certificate hash',
        ),
      );
    case 'development-key':
      return Uint8Array.of(SIGNER_KINDS.developmentKey);
    default:
      throw new TypeError('signer reference: unknown kind');
  }
}

/** 1 to 255 bytes, each printable ASCII 0x21-0x7E. Checked on raw bytes, before any decoding. */
export function isToken(bytes: ArrayLike<number>): boolean {
  return (
    bytes.length >= 1 &&
    bytes.length <= MAX_TOKEN_LENGTH &&
    Array.prototype.every.call(bytes, (byte: number) => byte >= 0x21 && byte <= 0x7e)
  );
}

/**
 * Whether `text` is a string whose UTF-8 encoding is a token. Every token byte is ASCII, so that is
 * a token of UTF-16 code units, each its own byte.
 */
export function isTokenString(text: unknown): text is string {
  return typeof text === 'string' && isToken(Array.from(text, (c) => c.charCodeAt(0)));
}

/** The bytes of ASCII `text`, which the caller has checked. */
export function asciiBytes(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(text, (c) => c.charCodeAt(0));
}

/**
 * A bigint in [minimum, maximum]. Anything else is the caller's fault, not the object's, so it throws
 * a TypeError or RangeError instead of applying no limit.
 */
export function bigIntIn(
  value: unknown,
  minimum: bigint,
  maximum: bigint | undefined,
  name: string,
): bigint {
  if (typeof value !== 'bigint') throw new TypeError(`${name} is not a bigint`);
  if (value < minimum || (maximum !== undefined && value > maximum)) {
    throw new RangeError(`${name} is out of range`);
  }
  return value;
}

/** Reads the protocol version before anything else: another version may lay the rest out differently. */
function parseHeader(data: Uint8Array): SignedObjectHeader {
  const reader = new Reader(data, malformed);
  const protocolVersion = { major: reader.u16(), minor: reader.u16() };
  if (compareVersions(protocolVersion, OLDEST_ACCEPTED_VERSION) < 0) {
    throw new SignedObjectRejection('protocol_version_below_floor');
  }
  if (compareVersions(protocolVersion, CURRENT_PROTOCOL_VERSION) > 0) {
    throw new SignedObjectRejection('unsupported_protocol_version');
  }
  const suite = reader.u16();
  const objectType = readToken(reader);
  // The engine bounds the type by the context under the current major version: 235 bytes for v1.
  if (contextFor(CURRENT_PROTOCOL_VERSION.major, objectType).length > MAX_CONTEXT_LENGTH) {
    throw malformed();
  }
  const fleetId = reader.bytes(UUID_LENGTH);
  const uniqueId = reader.bytes(UUID_LENGTH);
  const issuedAt = reader.i64();
  const expiresAt = reader.i64();
  const epoch = reader.u64();
  const rosterVersion = reader.u64();

  // u8 count, then exactly one identity label first and at most one presence label after it.
  const count = reader.u8();
  if (count < 1 || count > MAX_SIGNATURES) throw malformed();
  const labels: SignatureLabel[] = [];
  for (let index = 0; index < count; index++) labels.push(readLabel(reader));
  const [first, ...rest] = labels;
  if (!first || first.role !== 'identity' || rest.some((label) => label.role !== 'presence')) {
    throw malformed();
  }

  const audience = readToken(reader);
  if (expiresAt <= issuedAt || !reader.atEnd) throw malformed();
  return {
    protocolVersion,
    suite,
    objectType,
    fleetId,
    uniqueId,
    issuedAt,
    expiresAt,
    epoch,
    rosterVersion,
    signer: first.signer,
    presenceSigner: rest[0]?.signer ?? null,
    audience,
  };
}

/** SignerReference, then the role byte. */
function readLabel(reader: Reader): SignatureLabel {
  let signer: SignerReference;
  switch (reader.u8()) {
    case SIGNER_KINDS.rosterKey:
      signer = { kind: 'roster-key', id: readToken(reader) };
      break;
    case SIGNER_KINDS.sessionCertificate:
      signer = {
        kind: 'session-certificate',
        certificateHash: reader.bytes(CERTIFICATE_HASH_LENGTH),
      };
      break;
    case SIGNER_KINDS.developmentKey:
      signer = { kind: 'development-key' };
      break;
    default:
      throw malformed();
  }
  const role = ROLES[reader.u8()];
  if (!role) throw malformed();
  return { signer, role };
}

function encodeLabel({ signer, role }: SignatureLabel): Uint8Array<ArrayBuffer> {
  return concatBytes(encodeSignerReference(signer), Uint8Array.of(roleByte(role)));
}

/** A switch, not an object lookup, so a name such as toString or __proto__ is no role. */
function roleByte(role: SignatureRole): number {
  switch (role) {
    case 'identity':
      return 1;
    case 'presence':
      return 2;
    default:
      throw new TypeError('signature label: unknown role');
  }
}

function sameLabels(a: readonly SignatureLabel[], b: readonly SignatureLabel[]): boolean {
  return (
    a.length === b.length &&
    a.every((label, index) => {
      const other = b[index];
      return (
        other !== undefined &&
        label.role === other.role &&
        sameSignerReference(label.signer, other.signer)
      );
    })
  );
}

/** Public bytes only, so the comparison need not be constant-time. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function compareVersions(a: ProtocolVersion, b: ProtocolVersion): number {
  return a.major !== b.major ? a.major - b.major : a.minor - b.minor;
}

function contextFor(major: number, objectType: string): string {
  return `cerebryte/v${major}/object/${objectType}`;
}

/** A u8-length field holding a token, checked on its bytes before they become a string. */
function readToken(reader: Reader): string {
  const bytes = reader.bytes(reader.u8());
  if (!isToken(bytes)) throw malformed();
  return String.fromCharCode(...bytes);
}

function tokenBytes(text: string, name: string): Uint8Array<ArrayBuffer> {
  if (typeof text !== 'string') throw new TypeError(`${name} is not a string`);
  if (!isTokenString(text)) throw new RangeError(`${name} is not a token`);
  return asciiBytes(text);
}

function fixedBytes(data: Uint8Array, length: number, name: string): Uint8Array<ArrayBuffer> {
  const bytes = copyBytes(data, name);
  if (bytes.length !== length) throw new RangeError(`${name} is not ${length} bytes`);
  return bytes;
}

function u16(value: number, name: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'number') throw new TypeError(`${name} is not a number`);
  if (!Number.isInteger(value) || value < 0 || value > UINT16_MAX) {
    throw new RangeError(`${name} is not a u16`);
  }
  return bigEndian(BigInt(value), 2);
}

/** `value` as `size` big-endian bytes; a negative value in two's complement. */
function bigEndian(value: bigint, size: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(size);
  let rest = BigInt.asUintN(size * 8, value);
  for (let index = size - 1; index >= 0; index--, rest >>= 8n) bytes[index] = Number(rest & 0xffn);
  return bytes;
}

function short(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return concatBytes(Uint8Array.of(bytes.length), bytes);
}

function long(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.length > UINT32_MAX)
    throw new RangeError('signed object: a field exceeds 2^32 - 1 bytes');
  return concatBytes(bigEndian(BigInt(bytes.length), 4), bytes);
}
