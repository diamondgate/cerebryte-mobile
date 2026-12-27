// The adapter over the Android module: signing on the Keystore and BoringSSL, and the checks,
// X-Wing, HPKE and AES-GCM on BoringSSL. The fake has the functions the Kotlin module defines, and
// no others; scripts/crypto-native-android.test.mjs holds the Kotlin module to the adapter's names.
// provider-signing.test.ts covers the adapter's signing calls on any platform.
import { concatBytes } from '@cerebryte-mobile/core';
import { describe, expect, it, vi } from 'vitest';
import { createNativeCryptoProvider } from './provider';
import type { CryptoNativeModule } from './provider';

const filled = (length: number, value: number) => new Uint8Array(length).fill(value);
const TAG = filled(16, 0x7a);
const ID = 'cd'.repeat(16);

function handle<Methods extends object>(methods: Methods) {
  return {
    ...methods,
    releaseAsync: vi.fn(async (): Promise<void> => undefined),
    release: vi.fn((): void => undefined),
  };
}

/** A stand-in for the Android module's signing key, as a device's Keystore holds it. */
const signingKey = () =>
  handle({
    keyId: vi.fn(async () => ID),
    publicKey: vi.fn(async () => filled(2017, 0x50)),
    protection: vi.fn(async () => ({ mldsa: 'software' as const, ecdsa: 'hardware' as const })),
    sign: vi.fn(async (_message: Uint8Array, _context: Uint8Array) => filled(3309 + 71, 0x5e)),
  });

/** A stand-in for the Android module, every call recorded. */
function fakeAndroid() {
  const native = {
    generateSigningKey: vi.fn(async () => signingKey()),
    loadSigningKey: vi.fn(async (_id: string) => signingKey()),
    deleteSigningKey: vi.fn(async (_id: string): Promise<void> => undefined),
    sha256: vi.fn(async (_data: Uint8Array) => filled(32, 0x25)),
    sha512: vi.fn(async (_data: Uint8Array) => filled(64, 0x51)),
    randomBytes: vi.fn(async (length: number) => filled(length, 0xaa)),
    elapsedMilliseconds: vi.fn(() => 0),
    checkPublicKey: vi.fn(async (_publicKey: Uint8Array) => true),
    verify: vi.fn(async (..._args: Uint8Array[]) => true),
    checkEncapsulationKey: vi.fn(async (_publicKey: Uint8Array) => true),
    generateDecapsulationKey: vi.fn(async () =>
      handle({ publicKey: vi.fn(async () => filled(1216, 0x4b)) }),
    ),
    setupSender: vi.fn(async (_recipientPublicKey: Uint8Array, _info: Uint8Array) =>
      handle({
        encapsulation: vi.fn(async () => filled(1120, 0xe1)),
        seal: vi.fn(async (_additionalData: Uint8Array, plaintext: Uint8Array) =>
          concatBytes(plaintext, TAG),
        ),
      }),
    ),
    setupRecipient: vi.fn(async (_key: unknown, _encapsulation: Uint8Array, _info: Uint8Array) =>
      handle({
        open: vi.fn(async (_additionalData: Uint8Array, ciphertext: Uint8Array) =>
          ciphertext[0] === 0 ? null : ciphertext.slice(0, -16),
        ),
      }),
    ),
    aesGcmSeal: vi.fn(async (_key: Uint8Array, _nonce: Uint8Array, plaintext: Uint8Array) =>
      concatBytes(plaintext, TAG),
    ),
    aesGcmOpen: vi.fn(async (_key: Uint8Array, _nonce: Uint8Array, ciphertext: Uint8Array) =>
      ciphertext.slice(0, -16),
    ),
  } satisfies CryptoNativeModule;
  return { native, provider: createNativeCryptoProvider(native) };
}

describe('the Android module', () => {
  it('answers the checks and verify natively', async () => {
    const { native, provider } = fakeAndroid();

    await expect(provider.checkPublicKey(filled(2017, 4))).resolves.toBe(true);
    await expect(
      provider.verify(filled(2017, 4), filled(3380, 1), Uint8Array.of(1), Uint8Array.of(2)),
    ).resolves.toBe(true);
    await expect(provider.checkEncapsulationKey(filled(1216, 4))).resolves.toBe(true);

    expect(native.checkPublicKey).toHaveBeenCalledTimes(1);
    expect(native.verify).toHaveBeenCalledTimes(1);
    expect(native.checkEncapsulationKey).toHaveBeenCalledTimes(1);
  });

  it('runs X-Wing, HPKE and AES-GCM natively', async () => {
    const { native, provider } = fakeAndroid();
    const { privateKey, publicKey } = await provider.generateDecapsulationKey();
    const { encapsulation, context: sender } = await provider.setupSender(
      publicKey,
      Uint8Array.of(9),
    );
    const recipient = await provider.setupRecipient(privateKey, encapsulation, Uint8Array.of(9));
    const sealed = await sender.seal(Uint8Array.of(), Uint8Array.of(1, 2));

    await expect(recipient.open(Uint8Array.of(), sealed)).resolves.toEqual(Uint8Array.of(1, 2));
    const key = filled(32, 1);
    const nonce = filled(12, 2);
    const box = await provider.aesGcmSeal(key, nonce, Uint8Array.of(3), Uint8Array.of());
    await expect(provider.aesGcmOpen(key, nonce, box, Uint8Array.of())).resolves.toEqual(
      Uint8Array.of(3),
    );
    await provider.releaseDecapsulationKey(privateKey);
    await expect(
      provider.setupRecipient(privateKey, encapsulation, Uint8Array.of(9)),
    ).rejects.toThrow('The X-Wing key is released');

    expect(native.generateDecapsulationKey).toHaveBeenCalledTimes(1);
    expect(native.setupSender).toHaveBeenCalledTimes(1);
    expect(native.setupRecipient).toHaveBeenCalledTimes(1);
    expect(native.aesGcmSeal).toHaveBeenCalledTimes(1);
    expect(native.aesGcmOpen).toHaveBeenCalledTimes(1);
  });

  it('generates, signs with, loads and deletes signing keys natively', async () => {
    const { native, provider } = fakeAndroid();
    const key = await provider.generateSigningKey();

    await expect(provider.signingKeyId(key)).resolves.toBe(ID);
    await expect(provider.signingPublicKey(key)).resolves.toEqual(filled(2017, 0x50));
    await expect(provider.sign(key, Uint8Array.of(1), Uint8Array.of(2))).resolves.toEqual(
      filled(3309 + 71, 0x5e),
    );
    const loaded = await provider.loadSigningKey(ID);
    await provider.deleteSigningKey(ID);
    await expect(provider.sign(loaded, Uint8Array.of(1), Uint8Array.of())).rejects.toThrow(
      'The signing key is released',
    );

    expect(native.generateSigningKey).toHaveBeenCalledTimes(1);
    expect(native.loadSigningKey).toHaveBeenCalledWith(ID);
    expect(native.deleteSigningKey).toHaveBeenCalledWith(ID);
  });

  it('reports the ML-DSA-65 half as software and the ECDSA half as hardware', async () => {
    const { provider } = fakeAndroid();
    const key = await provider.generateSigningKey();

    await expect(provider.signingKeyProtection(key)).resolves.toEqual({
      mldsa: 'software',
      ecdsa: 'hardware',
    });
  });
});
