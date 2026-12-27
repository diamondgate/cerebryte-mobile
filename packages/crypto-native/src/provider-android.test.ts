// The adapter over the Android module: the checks, X-Wing, HPKE and AES-GCM on BoringSSL, and no
// signing yet. The fake has the functions the Kotlin module defines, and no others;
// scripts/crypto-native-android.test.mjs holds the Kotlin module to the adapter's names.
import { concatBytes } from '@cerebryte-mobile/core';
import { describe, expect, it, vi } from 'vitest';
import { createNativeCryptoProvider, UnsupportedError } from './provider';
import type { CryptoNativeModule } from './provider';

const filled = (length: number, value: number) => new Uint8Array(length).fill(value);
const TAG = filled(16, 0x7a);

function handle<Methods extends object>(methods: Methods) {
  return {
    ...methods,
    releaseAsync: vi.fn(async (): Promise<void> => undefined),
    release: vi.fn((): void => undefined),
  };
}

/** A stand-in for the Android module, every call recorded. */
function fakeAndroid() {
  const native = {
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

  const signing = [
    'generateSigningKey',
    'signingPublicKey',
    'sign',
    'loadSigningKey',
    'deleteSigningKey',
    'releaseSigningKey',
    'signingKeyId',
    'signingKeyProtection',
  ] as const;

  it.each(signing)('rejects %s as unsupported, as it cannot sign yet', async (method) => {
    const { native, provider } = fakeAndroid();
    const call = provider[method] as (...args: unknown[]) => Promise<unknown>;
    const error: unknown = await call(Uint8Array.of(1), Uint8Array.of(2)).catch(
      (reason: unknown) => reason,
    );

    expect(error).toBeInstanceOf(UnsupportedError);
    expect((error as Error).message).toContain(method);
    for (const fn of Object.values(native)) expect(fn).not.toHaveBeenCalled();
  });
});
