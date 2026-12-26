// The app's CryptoProvider over the platform's native cryptography: CryptoKit on iOS, the Java
// platform providers on Android. The native module so far supplies the hashes and random bytes.
// Every other method fails closed: it rejects as unsupported, or resolves false where the
// contract says it never rejects. This file imports nothing from Expo, so it is tested against a
// fake native module.
import { copyBytes } from '@cerebryte-mobile/core';
import type { CryptoProvider } from '@cerebryte-mobile/core';

/** The calls the adapter makes on the native module. */
export interface CryptoNativeModule {
  sha256(data: Uint8Array): Promise<Uint8Array>;
  sha512(data: Uint8Array): Promise<Uint8Array>;
  /** Rejects a length outside 0 to MAX_RANDOM_BYTES. */
  randomBytes(length: number): Promise<Uint8Array>;
  /** Milliseconds from any origin on a monotonic clock that keeps counting while the device sleeps. */
  elapsedMilliseconds(): number;
}

/**
 * The most bytes one `randomBytes` call returns, the limit WebCrypto's getRandomValues sets. The
 * native module holds calls to it too, so an absurd length is refused instead of exhausting memory.
 */
export const MAX_RANDOM_BYTES = 65_536;

const SHA256_LENGTH = 32;
const SHA512_LENGTH = 64;

/** The rejection of a method the native module does not implement yet. */
export class UnsupportedError extends Error {
  override readonly name = 'UnsupportedError';
  readonly code = 'unsupported';

  constructor(method: string) {
    super(`${method} is unsupported: the native crypto provider does not implement it`);
  }
}

/**
 * The provider has no key handles yet: every method that would mint or take one rejects, so no
 * value of either handle type exists.
 */
export type NativeCryptoProvider = CryptoProvider<never, never>;

export function createNativeCryptoProvider(native: CryptoNativeModule): NativeCryptoProvider {
  return {
    // Methods that may reject, and so do.
    generateSigningKey: unsupported('generateSigningKey'),
    signingPublicKey: unsupported('signingPublicKey'),
    sign: unsupported('sign'),
    generateDecapsulationKey: unsupported('generateDecapsulationKey'),
    // No decapsulation key can exist, so there is nothing to release.
    releaseDecapsulationKey: unsupported('releaseDecapsulationKey'),
    // The core reads these rejections as sealing_failed, and as invalid_encapsulation or
    // payload_unseal_failed.
    setupSender: unsupported('setupSender'),
    setupRecipient: unsupported('setupRecipient'),
    aesGcmSeal: unsupported('aesGcmSeal'),
    aesGcmOpen: unsupported('aesGcmOpen'),

    // The contract says these never reject, so they fail closed: no key passes a check and no
    // signature verifies.
    checkPublicKey: refuse,
    verify: refuse,
    checkEncapsulationKey: refuse,

    async sha256(data) {
      const digest = await native.sha256(copyBytes(data, 'sha256: data'));
      return checkedBytes(digest, SHA256_LENGTH, 'sha256');
    },

    async sha512(data) {
      const digest = await native.sha512(copyBytes(data, 'sha512: data'));
      return checkedBytes(digest, SHA512_LENGTH, 'sha512');
    },

    async randomBytes(length) {
      if (!Number.isSafeInteger(length) || length < 0) {
        throw new RangeError('randomBytes: length is not a non-negative integer');
      }
      if (length > MAX_RANDOM_BYTES) {
        throw new RangeError(`randomBytes: length is over ${MAX_RANDOM_BYTES}`);
      }
      return checkedBytes(await native.randomBytes(length), length, 'randomBytes');
    },
  };
}

function unsupported(method: string): () => Promise<never> {
  return async () => {
    throw new UnsupportedError(method);
  };
}

async function refuse(): Promise<boolean> {
  return false;
}

/** The native answer, refused unless it is a Uint8Array of the length the method promises. */
function checkedBytes(answer: unknown, length: number, method: string): Uint8Array {
  if (!(answer instanceof Uint8Array) || answer.length !== length) {
    throw new TypeError(`${method}: the native module did not return ${length} bytes`);
  }
  return answer;
}
