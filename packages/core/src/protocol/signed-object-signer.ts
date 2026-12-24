// Signing a signed object (docs/spec/signed-object.md): the header and body in the engine's wire
// layout, each signature made by the platform's CryptoProvider over M = ProtectedHeader || BodyDigest
// with the context "cerebryte/v1/object/<objectType>".
import { concatBytes, copyBytes } from '../bytes';
import type { CryptoProvider } from '../crypto/provider';
import {
  type SignatureSlot,
  type SignedObjectHeader,
  type SignerReference,
  asciiBytes,
  CURRENT_PROTOCOL_VERSION,
  DIGEST_LENGTH,
  encodeHeader,
  encodeSignedObject,
  SALT_LENGTH,
  signatureContext,
  signatureInput,
  SUITE_COMPOSITE_MLDSA65_ECDSA_P256,
  UUID_LENGTH,
} from './signed-object';

/** The provider methods the signer uses. */
export type SignerCrypto<SigningKey> = Pick<
  CryptoProvider<SigningKey, unknown>,
  'sign' | 'sha256' | 'randomBytes'
>;

/**
 * The header fields the signer's caller chooses. The protocol version (1.0), the suite (1) and the
 * 128-bit unique id are set when signing.
 */
export type SignedObjectDraft = Omit<SignedObjectHeader, 'protocolVersion' | 'suite' | 'uniqueId'>;

export interface SignedObjectKeys<SigningKey> {
  /** Makes the identity signature, as the draft's signer. */
  readonly identity: SigningKey;
  /** Makes the presence signature; given exactly when the draft names a presence signer. */
  readonly presence?: SigningKey;
}

/**
 * Signs `body` under the header `draft` describes, with a fresh unique id and salt from the
 * provider, and returns the object's wire bytes. Throws TypeError or RangeError, signing nothing, for
 * a draft the parser would refuse or keys that do not match its signer list.
 */
export async function signSignedObject<SigningKey>(
  crypto: SignerCrypto<SigningKey>,
  draft: SignedObjectDraft,
  body: Uint8Array,
  keys: SignedObjectKeys<SigningKey>,
): Promise<Uint8Array<ArrayBuffer>> {
  // Read and copied before the first await, so the bytes signed are the bytes framed.
  const content = copyBytes(body, 'sign: body');
  const { identity, presence } = keys;
  if ((draft.presenceSigner === null) !== (presence === undefined)) {
    throw new TypeError(
      'sign: a presence key is given exactly when the draft names a presence signer',
    );
  }
  const fields = {
    objectType: draft.objectType,
    fleetId: copyBytes(draft.fleetId, 'sign: fleet id'),
    issuedAt: draft.issuedAt,
    expiresAt: draft.expiresAt,
    epoch: draft.epoch,
    rosterVersion: draft.rosterVersion,
    signer: copyReference(draft.signer),
    presenceSigner: draft.presenceSigner === null ? null : copyReference(draft.presenceSigner),
    audience: draft.audience,
  };
  const header: SignedObjectHeader = {
    ...fields,
    protocolVersion: CURRENT_PROTOCOL_VERSION,
    suite: SUITE_COMPOSITE_MLDSA65_ECDSA_P256,
    uniqueId: await randomBytes(crypto, UUID_LENGTH),
  };
  const encodedHeader = encodeHeader(header);
  const salt = await randomBytes(crypto, SALT_LENGTH);
  const bodyDigest = copyBytes(await crypto.sha256(concatBytes(salt, content)), 'sign: digest');
  if (bodyDigest.length !== DIGEST_LENGTH) throw new Error('sign: the provider gave a bad digest');

  const message = signatureInput({ encodedHeader, bodyDigest });
  const context = asciiBytes(signatureContext(header));
  const signatures: SignatureSlot[] = [
    {
      signer: header.signer,
      role: 'identity',
      signature: await crypto.sign(identity, message, context),
    },
  ];
  if (header.presenceSigner && presence !== undefined) {
    signatures.push({
      signer: header.presenceSigner,
      role: 'presence',
      signature: await crypto.sign(presence, message, context),
    });
  }
  return encodeSignedObject({ encodedHeader, bodyDigest, salt, body: content, signatures });
}

/** A copy, so a caller changing the draft while it is signed cannot split header and slots. */
function copyReference(reference: SignerReference): SignerReference {
  switch (reference.kind) {
    case 'roster-key':
      return { kind: 'roster-key', id: reference.id };
    case 'session-certificate':
      return {
        kind: 'session-certificate',
        certificateHash: copyBytes(reference.certificateHash, 'sign: certificate hash'),
      };
    case 'development-key':
      return { kind: 'development-key' };
    default:
      throw new TypeError('sign: unknown signer reference kind');
  }
}

async function randomBytes(
  crypto: Pick<CryptoProvider<unknown, unknown>, 'randomBytes'>,
  length: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = copyBytes(await crypto.randomBytes(length), 'sign: random bytes');
  if (bytes.length !== length) throw new Error('sign: the provider gave the wrong number of bytes');
  return bytes;
}
