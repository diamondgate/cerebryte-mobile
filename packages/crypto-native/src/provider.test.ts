import { describe, expect, it, vi } from 'vitest';
import { createNativeCryptoProvider, MAX_RANDOM_BYTES, UnsupportedError } from './provider';
import type { CryptoNativeModule } from './provider';

const filled = (length: number, value: number) => new Uint8Array(length).fill(value);

/**
 * A stand-in for the native module that records its calls and answers with fixed bytes, unless an
 * override answers instead.
 */
function fakeNative(overrides: Partial<CryptoNativeModule> = {}) {
  const native = {
    sha256: vi.fn(async (_data: Uint8Array): Promise<Uint8Array> => filled(32, 0x25)),
    sha512: vi.fn(async (_data: Uint8Array): Promise<Uint8Array> => filled(64, 0x51)),
    randomBytes: vi.fn(async (length: number): Promise<Uint8Array> => filled(length, 0xaa)),
    elapsedMilliseconds: vi.fn(() => 0),
  };
  return { native, provider: createNativeCryptoProvider({ ...native, ...overrides }) };
}

/** Calls the provider the way untyped code could, so the bounds can be broken. */
const loosely = (method: (...args: never[]) => Promise<unknown>, ...args: unknown[]) =>
  (method as (...args: unknown[]) => Promise<unknown>)(...args);

describe.each([
  ['sha256', 32],
  ['sha512', 64],
] as const)('%s', (name, length) => {
  it(`returns the native module's ${length} bytes for a copy of the data`, async () => {
    const { native, provider } = fakeNative();
    const backing = Uint8Array.of(9, 1, 2, 3, 9);
    const data = backing.subarray(1, 4);

    const digest = await provider[name](data);

    expect(digest).toEqual(filled(length, name === 'sha256' ? 0x25 : 0x51));
    expect(native[name]).toHaveBeenCalledTimes(1);
    const passed = native[name].mock.calls[0]?.[0];
    expect(passed).toEqual(Uint8Array.of(1, 2, 3));
    expect(passed).not.toBe(data);
    expect(passed?.buffer).not.toBe(backing.buffer);
  });

  it('hashes empty data', async () => {
    const { native, provider } = fakeNative();
    await provider[name](new Uint8Array(0));
    expect(native[name].mock.calls[0]?.[0]).toEqual(new Uint8Array(0));
  });

  it.each([
    ['undefined', undefined],
    ['a string', 'abc'],
    ['an array of numbers', [1, 2, 3]],
    ['an ArrayBuffer', new ArrayBuffer(3)],
    ['an Int8Array', new Int8Array(3)],
  ])('rejects %s as data without calling the native module', async (_label, data) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider[name], data)).rejects.toThrow(TypeError);
    expect(native[name]).not.toHaveBeenCalled();
  });

  it.each([
    ['too short', filled(length - 1, 0)],
    ['too long', filled(length + 1, 0)],
    ['not a Uint8Array', Array.from(filled(length, 0))],
    ['missing', undefined],
  ])('rejects a native answer that is %s', async (_label, answer) => {
    const { provider } = fakeNative({ [name]: async () => answer as Uint8Array });
    await expect(provider[name](Uint8Array.of(1))).rejects.toThrow(TypeError);
  });

  it("passes on the native module's rejection", async () => {
    const failure = new Error('native failure');
    const { provider } = fakeNative({
      [name]: async () => {
        throw failure;
      },
    });
    await expect(provider[name](Uint8Array.of(1))).rejects.toBe(failure);
  });
});

describe('randomBytes', () => {
  it.each([0, 1, 32, MAX_RANDOM_BYTES])("returns the native module's %i bytes", async (length) => {
    const { native, provider } = fakeNative();
    expect(await provider.randomBytes(length)).toEqual(filled(length, 0xaa));
    expect(native.randomBytes).toHaveBeenCalledWith(length);
  });

  it('allows at most 65536 bytes a call, as WebCrypto getRandomValues does', () => {
    expect(MAX_RANDOM_BYTES).toBe(65_536);
  });

  it.each([
    ['a negative length', -1],
    ['a fractional length', 1.5],
    ['NaN', Number.NaN],
    ['Infinity', Number.POSITIVE_INFINITY],
    ['an unsafe integer', 2 ** 53],
    ['a length over the limit', MAX_RANDOM_BYTES + 1],
    ['a numeric string', '8'],
    ['a bigint', 8n],
    ['undefined', undefined],
  ])('rejects %s without calling the native module', async (_label, length) => {
    const { native, provider } = fakeNative();
    const result = loosely(provider.randomBytes, length);
    expect(result).toBeInstanceOf(Promise);
    await expect(result).rejects.toThrow(RangeError);
    expect(native.randomBytes).not.toHaveBeenCalled();
  });

  it.each([
    ['too short', filled(31, 0)],
    ['too long', filled(33, 0)],
    ['not a Uint8Array', Array.from(filled(32, 0))],
  ])('rejects a native answer that is %s', async (_label, answer) => {
    const { provider } = fakeNative({ randomBytes: async () => answer as Uint8Array });
    await expect(provider.randomBytes(32)).rejects.toThrow(TypeError);
  });
});

describe('methods the native module does not implement yet', () => {
  const unsupported = [
    'generateSigningKey',
    'signingPublicKey',
    'sign',
    'generateDecapsulationKey',
    'releaseDecapsulationKey',
    'setupSender',
    'setupRecipient',
    'aesGcmSeal',
    'aesGcmOpen',
  ] as const;

  it.each(unsupported)('%s rejects as unsupported', async (method) => {
    const { native, provider } = fakeNative();
    const args = [Uint8Array.of(1), Uint8Array.of(2), Uint8Array.of(3), Uint8Array.of(4)];
    const result = loosely(provider[method], ...args);
    expect(result).toBeInstanceOf(Promise);
    const error: unknown = await result.catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(UnsupportedError);
    expect(error).toMatchObject({ name: 'UnsupportedError', code: 'unsupported' });
    expect((error as Error).message).toContain(method);
    for (const call of Object.values(native)) expect(call).not.toHaveBeenCalled();
  });

  const neverReject = ['checkPublicKey', 'verify', 'checkEncapsulationKey'] as const;

  it.each(neverReject)('%s resolves false, never rejecting', async (method) => {
    const { native, provider } = fakeNative();
    const wellFormed = [filled(2017, 4), filled(3380, 1), Uint8Array.of(1), Uint8Array.of(2)];
    await expect(loosely(provider[method], ...wellFormed)).resolves.toBe(false);
    await expect(loosely(provider[method])).resolves.toBe(false);
    await expect(loosely(provider[method], null, 'x', 7, {})).resolves.toBe(false);
    for (const call of Object.values(native)) expect(call).not.toHaveBeenCalled();
  });

  it('covers every method of the provider', () => {
    const { provider } = fakeNative();
    expect(Object.keys(provider).sort()).toEqual(
      [...unsupported, ...neverReject, 'sha256', 'sha512', 'randomBytes'].sort(),
    );
  });
});
