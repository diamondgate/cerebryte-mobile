// The adapter over a native module that signs, as on iOS.
import { describe, expect, it, vi } from 'vitest';
import { createNativeCryptoProvider } from './provider';
import type {
  CryptoNativeModule,
  DecapsulationKeyHandle,
  SigningKeyHandle,
  SigningKeyProtection,
} from './provider';

const filled = (length: number, value: number) => new Uint8Array(length).fill(value);
const ID = 'ab'.repeat(16);
const OTHER_ID = '0123456789abcdef'.repeat(2);
const SIGNATURE = filled(3309 + 71, 0x5e);
const HARDWARE: SigningKeyProtection = { mldsa: 'hardware', ecdsa: 'hardware' };

/** A fake native handle with Expo's release and the module's releaseAsync, both recorded. */
function handle<Methods extends object>(methods: Methods) {
  return {
    ...methods,
    releaseAsync: vi.fn(async (): Promise<void> => undefined),
    release: vi.fn((): void => undefined),
  };
}

const fakeSigningKey = (id = ID) =>
  handle({
    keyId: vi.fn(async (): Promise<unknown> => id),
    publicKey: vi.fn(async (): Promise<unknown> => filled(2017, 0x50)),
    protection: vi.fn(async (): Promise<unknown> => HARDWARE),
    sign: vi.fn(async (_message: Uint8Array, _context: Uint8Array): Promise<unknown> => SIGNATURE),
  });

type FakeSigningKey = ReturnType<typeof fakeSigningKey>;

/**
 * A stand-in for the iOS module's signing calls, and an X-Wing key for the branding checks:
 * every call recorded, and every signing key it mints kept, unless an override answers instead.
 */
function fakeNative(overrides: Partial<CryptoNativeModule> = {}) {
  const keys: FakeSigningKey[] = [];
  const mint = (id?: string) => {
    keys.push(fakeSigningKey(id));
    return keys.at(-1)!;
  };
  const native = {
    sha256: vi.fn(async (_data: Uint8Array) => filled(32, 0x25)),
    sha512: vi.fn(async (_data: Uint8Array) => filled(64, 0x51)),
    randomBytes: vi.fn(async (length: number) => filled(length, 0xaa)),
    elapsedMilliseconds: vi.fn(() => 0),
    generateSigningKey: vi.fn(async () => mint()),
    loadSigningKey: vi.fn(async (id: string) => mint(id)),
    deleteSigningKey: vi.fn(async (_id: string): Promise<void> => undefined),
    generateDecapsulationKey: vi.fn(async () =>
      handle({ publicKey: vi.fn(async () => filled(1216, 0x4b)) }),
    ),
    setupRecipient: vi.fn(async () => handle({ open: vi.fn(async () => null) })),
  };
  const provider = createNativeCryptoProvider({
    ...native,
    ...overrides,
  } as unknown as CryptoNativeModule);
  return { native, keys, provider };
}

/** A provider with one generated key, and that key's native handle. */
async function withKey() {
  const fake = fakeNative();
  const key = await fake.provider.generateSigningKey();
  return { ...fake, key, nativeKey: fake.keys[0]! };
}

/** Calls the provider the way untyped code could, so the bounds can be broken. */
const loosely = (method: (...args: never[]) => Promise<unknown>, ...args: unknown[]) =>
  (method as (...args: unknown[]) => Promise<unknown>)(...args);

/** A promise and the function that settles it, to hold a native call open. */
function held<T>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((settle) => {
    resolve = settle;
  });
  return { promise, resolve };
}

/** Lets every pending promise callback run. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('generateSigningKey', () => {
  it('gives an opaque handle to a natively minted key, its public key, id and protection', async () => {
    const { key, keys, provider } = await withKey();
    expect(Object.keys(key)).toEqual([]);
    expect(keys).toHaveLength(1);
    expect(await provider.signingPublicKey(key)).toEqual(filled(2017, 0x50));
    expect(await provider.signingKeyId(key)).toBe(ID);
    expect(await provider.signingKeyProtection(key)).toEqual(HARDWARE);
  });

  it('gives a fresh copy of the public key and the protection each time', async () => {
    const { key, provider } = await withKey();
    const publicKey = await provider.signingPublicKey(key);
    publicKey.fill(0);
    expect(await provider.signingPublicKey(key)).toEqual(filled(2017, 0x50));
    const protection = (await provider.signingKeyProtection(key)) as { mldsa: string };
    protection.mldsa = 'software';
    expect(await provider.signingKeyProtection(key)).toEqual(HARDWARE);
  });

  it('reports software halves as the native module does', async () => {
    const nativeKey = fakeSigningKey();
    nativeKey.protection.mockResolvedValue({ ecdsa: 'software', mldsa: 'software' });
    const { provider } = fakeNative({ generateSigningKey: async () => nativeKey as never });
    const key = await provider.generateSigningKey();
    expect(await provider.signingKeyProtection(key)).toEqual({
      mldsa: 'software',
      ecdsa: 'software',
    });
  });

  it("passes on the native module's refusal, such as a missing Secure Enclave", async () => {
    const failure = new Error('the Secure Enclave could not make an ML-DSA-65 and a P-256 key');
    const { provider } = fakeNative({ generateSigningKey: () => Promise.reject(failure) });
    await expect(provider.generateSigningKey()).rejects.toBe(failure);
  });

  it.each([
    ['nothing', undefined],
    ['bytes', filled(2017, 1)],
    ['an object without sign', { keyId() {}, publicKey() {}, protection() {}, releaseAsync() {} }],
  ])('rejects a native answer of %s', async (_label, answer) => {
    const { provider } = fakeNative({ generateSigningKey: async () => answer as never });
    await expect(provider.generateSigningKey()).rejects.toThrow(TypeError);
  });

  it.each<[string, keyof FakeSigningKey, unknown]>([
    ['an id that is not a string', 'keyId', 7],
    ['an id in upper case', 'keyId', ID.toUpperCase()],
    ['an id of 31 digits', 'keyId', ID.slice(1)],
    ['a public key of 2016 bytes', 'publicKey', filled(2016, 0x50)],
    ['a public key that is not bytes', 'publicKey', 'key'],
    ['no protection', 'protection', undefined],
    ['a protection of null', 'protection', null],
    ['a protection without ecdsa', 'protection', { mldsa: 'hardware' }],
    ['a protection with more', 'protection', { ...HARDWARE, x: 'hardware' }],
    ['a protection that is neither', 'protection', { mldsa: 'tee', ecdsa: 'hardware' }],
    ['a protection that is a string', 'protection', 'hardware'],
  ])('rejects a key with %s, and releases the native key', async (_label, method, answer) => {
    const nativeKey = fakeSigningKey();
    (nativeKey[method] as ReturnType<typeof vi.fn>).mockResolvedValue(answer);
    const { provider } = fakeNative({ generateSigningKey: async () => nativeKey as never });
    await expect(provider.generateSigningKey()).rejects.toThrow(TypeError);
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
    expect(nativeKey.release).toHaveBeenCalledTimes(1);
  });
});

describe('a generated key the adapter refuses', () => {
  it('has its stored item removed, as a best effort, once its id is known', async () => {
    const nativeKey = fakeSigningKey();
    nativeKey.protection.mockResolvedValue({ mldsa: 'tee', ecdsa: 'hardware' });
    const { native, provider } = fakeNative({ generateSigningKey: async () => nativeKey as never });
    await expect(provider.generateSigningKey()).rejects.toThrow(TypeError);
    expect(native.deleteSigningKey.mock.calls).toEqual([[ID]]);
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it('keeps its own rejection when removing the item fails', async () => {
    const nativeKey = fakeSigningKey();
    nativeKey.publicKey.mockResolvedValue(filled(2016, 0x50));
    const { native, provider } = fakeNative({ generateSigningKey: async () => nativeKey as never });
    native.deleteSigningKey.mockRejectedValueOnce(new Error('the Keychain failed'));
    await expect(provider.generateSigningKey()).rejects.toThrow(
      'publicKey: the native module did not return 2017 bytes',
    );
    expect(native.deleteSigningKey).toHaveBeenCalledTimes(1);
  });

  it('leaves its item where its id itself is refused, as nothing says which it is', async () => {
    const nativeKey = fakeSigningKey();
    nativeKey.keyId.mockResolvedValue('not an id');
    const { native, provider } = fakeNative({ generateSigningKey: async () => nativeKey as never });
    await expect(provider.generateSigningKey()).rejects.toThrow(TypeError);
    expect(native.deleteSigningKey).not.toHaveBeenCalled();
  });

  it('is not a loaded key: a refused load leaves the stored key alone', async () => {
    const nativeKey = fakeSigningKey(OTHER_ID);
    const { native, provider } = fakeNative({ loadSigningKey: async () => nativeKey as never });
    await expect(provider.loadSigningKey(ID)).rejects.toThrow(TypeError);
    expect(native.deleteSigningKey).not.toHaveBeenCalled();
  });
});

describe('sign', () => {
  it('signs copies of the message and context, and gives the native signature', async () => {
    const { key, nativeKey, provider } = await withKey();
    const message = Uint8Array.of(1, 2, 3);
    const context = filled(255, 7);
    expect(await provider.sign(key, message, context)).toEqual(SIGNATURE);
    expect(nativeKey.sign.mock.calls[0]).toEqual([message, context]);
    expect(nativeKey.sign.mock.calls[0]?.[0]).not.toBe(message);
    expect(nativeKey.sign.mock.calls[0]?.[1]).not.toBe(context);
  });

  it.each([
    ['a context of 256 bytes', [Uint8Array.of(1), filled(256, 7)], RangeError],
    ['a message that is not bytes', ['message', Uint8Array.of(7)], TypeError],
    ['a context that is not bytes', [Uint8Array.of(1), [7]], TypeError],
    ['no context', [Uint8Array.of(1)], TypeError],
  ])('rejects %s without the native module', async (_label, args, error) => {
    const { key, nativeKey, provider } = await withKey();
    await expect(loosely(provider.sign, key, ...args)).rejects.toThrow(error);
    expect(nativeKey.sign).not.toHaveBeenCalled();
  });

  it.each([
    ['the shortest DER ECDSA half', 3309 + 8],
    ['the longest DER ECDSA half', 3309 + 72],
  ])('takes a native signature with %s', async (_label, length) => {
    const { key, nativeKey, provider } = await withKey();
    nativeKey.sign.mockResolvedValueOnce(filled(length, 1));
    expect(await provider.sign(key, Uint8Array.of(1), new Uint8Array(0))).toHaveLength(length);
  });

  it.each([
    ['an ECDSA half under 8 bytes', filled(3309 + 7, 1)],
    ['an ECDSA half over 72 bytes', filled(3309 + 73, 1)],
    ['no ECDSA half', filled(3309, 1)],
    ['not bytes', Array.from(SIGNATURE)],
    ['nothing', undefined],
  ])('rejects a native signature of %s, and the key still signs', async (_label, answer) => {
    const { key, nativeKey, provider } = await withKey();
    nativeKey.sign.mockResolvedValueOnce(answer);
    await expect(provider.sign(key, Uint8Array.of(1), new Uint8Array(0))).rejects.toThrow(
      'sign: the native module did not return a composite signature',
    );
    expect(await provider.sign(key, Uint8Array.of(1), new Uint8Array(0))).toEqual(SIGNATURE);
    expect(nativeKey.releaseAsync).not.toHaveBeenCalled();
  });

  it("passes on the native module's rejection", async () => {
    const { key, nativeKey, provider } = await withKey();
    const failure = new Error('sign: refused by CryptoKit');
    nativeKey.sign.mockRejectedValueOnce(failure);
    await expect(provider.sign(key, Uint8Array.of(1), new Uint8Array(0))).rejects.toBe(failure);
  });

  it('signs one at a time, in the order the calls are made', async () => {
    const { key, nativeKey, provider } = await withKey();
    const first = held<unknown>();
    nativeKey.sign.mockReturnValueOnce(first.promise);
    const signatures = [
      provider.sign(key, Uint8Array.of(1), new Uint8Array(0)),
      provider.sign(key, Uint8Array.of(2), new Uint8Array(0)),
    ];
    await settle();
    expect(nativeKey.sign).toHaveBeenCalledTimes(1);
    first.resolve(SIGNATURE);
    await Promise.all(signatures);
    expect(nativeKey.sign.mock.calls.map(([message]) => message[0])).toEqual([1, 2]);
  });
});

describe('releaseSigningKey', () => {
  it('releases after the calls made before it, then rejects every later call', async () => {
    const { key, nativeKey, provider } = await withKey();
    const first = held<unknown>();
    nativeKey.sign.mockReturnValueOnce(first.promise);
    const signature = provider.sign(key, Uint8Array.of(1), new Uint8Array(0));
    const release = provider.releaseSigningKey(key);
    await settle();
    expect(nativeKey.releaseAsync).not.toHaveBeenCalled();
    first.resolve(SIGNATURE);
    await expect(signature).resolves.toEqual(SIGNATURE);
    await release;
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
    expect(nativeKey.release).toHaveBeenCalledTimes(1);
    expect(nativeKey.releaseAsync.mock.invocationCallOrder[0]).toBeLessThan(
      nativeKey.release.mock.invocationCallOrder[0] ?? 0,
    );
    for (const call of [
      provider.sign(key, Uint8Array.of(1), new Uint8Array(0)),
      provider.signingPublicKey(key),
      provider.signingKeyId(key),
      provider.signingKeyProtection(key),
    ]) {
      await expect(call).rejects.toThrow('The signing key is released');
    }
    await provider.releaseSigningKey(key);
    expect(nativeKey.sign).toHaveBeenCalledTimes(1);
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it('still detaches, and stays released, when the native release rejects', async () => {
    const { key, nativeKey, provider } = await withKey();
    nativeKey.releaseAsync.mockRejectedValueOnce(new Error('native failure'));
    await expect(provider.releaseSigningKey(key)).rejects.toThrow('native failure');
    expect(nativeKey.release).toHaveBeenCalledTimes(1);
    await expect(provider.sign(key, Uint8Array.of(1), new Uint8Array(0))).rejects.toThrow(
      'The signing key is released',
    );
  });
});

describe('a signing key handle', () => {
  /** Every call that takes a signing key, with `key`. */
  const calls = (key: unknown) =>
    [
      ['sign', [key, Uint8Array.of(1), new Uint8Array(0)]],
      ['signingPublicKey', [key]],
      ['signingKeyId', [key]],
      ['signingKeyProtection', [key]],
      ['releaseSigningKey', [key]],
    ] as const;

  it.each([
    ['an empty object', {}],
    ['a native key itself', fakeSigningKey()],
    ['nothing', undefined],
  ])('is refused when it is %s, as only the provider makes keys', async (_label, key) => {
    const { provider } = fakeNative();
    for (const [method, args] of calls(key)) {
      await expect(loosely(provider[method], ...args), method).rejects.toThrow(
        'not a signing key of this provider',
      );
    }
  });

  it('is refused when made through the constructor of one the provider minted', async () => {
    const { key, provider } = await withKey();
    const Handle = key.constructor as new () => object;
    const forged = new Handle();
    for (const [method, args] of calls(forged)) {
      await expect(loosely(provider[method], ...args), method).rejects.toThrow(
        'not a signing key of this provider',
      );
    }
  });

  it('is refused by another provider, and left to the one that minted it', async () => {
    const theirs = await withKey();
    const ours = fakeNative();
    for (const [method, args] of calls(theirs.key)) {
      await expect(loosely(ours.provider[method], ...args), method).rejects.toThrow(
        'not a signing key of this provider',
      );
    }
    expect(theirs.nativeKey.releaseAsync).not.toHaveBeenCalled();
    expect(await theirs.provider.sign(theirs.key, Uint8Array.of(1), new Uint8Array(0))).toEqual(
      SIGNATURE,
    );
  });

  it('is a type of its own, which the type checker takes no other object for', () => {
    const asSigningKey = (key: SigningKeyHandle) => key;
    const asDecapsulationKey = (key: DecapsulationKeyHandle) => key;
    // @ts-expect-error: an X-Wing handle is not a signing key handle
    asSigningKey(null as unknown as DecapsulationKeyHandle);
    // @ts-expect-error: nor the other way round
    asDecapsulationKey(null as unknown as SigningKeyHandle);
    // @ts-expect-error: nor is a plain object
    asSigningKey({});
  });

  it('is not an X-Wing key, nor an X-Wing key a signing key', async () => {
    const { key, native, provider } = await withKey();
    const { privateKey } = await provider.generateDecapsulationKey();
    await expect(
      loosely(provider.setupRecipient, key, filled(1120, 2), new Uint8Array(0)),
    ).rejects.toThrow('not a decapsulation key of this provider');
    await expect(loosely(provider.releaseDecapsulationKey, key)).rejects.toThrow(TypeError);
    await expect(
      loosely(provider.sign, privateKey, Uint8Array.of(1), new Uint8Array(0)),
    ).rejects.toThrow('not a signing key of this provider');
    expect(native.setupRecipient).not.toHaveBeenCalled();
  });
});

describe('loadSigningKey', () => {
  it('gives a handle to the stored key under the id', async () => {
    const { keys, native, provider } = fakeNative();
    const key = await provider.loadSigningKey(OTHER_ID);
    expect(native.loadSigningKey).toHaveBeenCalledWith(OTHER_ID);
    expect(await provider.signingKeyId(key)).toBe(OTHER_ID);
    expect(await provider.sign(key, Uint8Array.of(1), new Uint8Array(0))).toEqual(SIGNATURE);
    expect(keys[0]!.sign).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['not a string', 7, TypeError],
    ['missing', undefined, TypeError],
    ['empty', '', RangeError],
    ['in upper case', ID.toUpperCase(), RangeError],
    ['31 digits', ID.slice(1), RangeError],
    ['33 digits', `${ID}0`, RangeError],
    ['a path', `../${ID.slice(3)}`, RangeError],
  ])('rejects an id that is %s without the native module', async (_label, id, error) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider.loadSigningKey, id)).rejects.toThrow(error);
    expect(native.loadSigningKey).not.toHaveBeenCalled();
  });

  it('rejects, and releases, a native key under another id', async () => {
    const nativeKey = fakeSigningKey(ID);
    const { provider } = fakeNative({ loadSigningKey: async () => nativeKey as never });
    await expect(provider.loadSigningKey(OTHER_ID)).rejects.toThrow(
      'loadSigningKey: the native module returned another key',
    );
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it("passes on the native module's refusal of an id", async () => {
    const failure = new Error('loadSigningKey: no signing key is stored under that id');
    const { provider } = fakeNative({ loadSigningKey: () => Promise.reject(failure) });
    await expect(provider.loadSigningKey(ID)).rejects.toBe(failure);
  });
});

describe('deleteSigningKey', () => {
  it('releases every handle this provider minted to the key, then deletes it', async () => {
    const { key, keys, native, provider } = await withKey();
    const loaded = await provider.loadSigningKey(ID);
    const other = await provider.loadSigningKey(OTHER_ID);
    await provider.deleteSigningKey(ID);
    expect(native.deleteSigningKey).toHaveBeenCalledWith(ID);
    for (const nativeKey of keys.slice(0, 2)) {
      expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
      expect(nativeKey.releaseAsync.mock.invocationCallOrder[0]).toBeLessThan(
        native.deleteSigningKey.mock.invocationCallOrder[0] ?? 0,
      );
    }
    for (const handle of [key, loaded]) {
      await expect(provider.sign(handle, Uint8Array.of(1), new Uint8Array(0))).rejects.toThrow(
        'The signing key is released',
      );
    }
    expect(keys[2]!.releaseAsync).not.toHaveBeenCalled();
    expect(await provider.sign(other, Uint8Array.of(1), new Uint8Array(0))).toEqual(SIGNATURE);
  });

  it('refuses, and releases, a key whose load began before the delete', async () => {
    const { keys, native, provider } = fakeNative();
    const loading = provider.loadSigningKey(ID);
    await provider.deleteSigningKey(ID);
    await expect(loading).rejects.toThrow('loadSigningKey: the key was deleted while it loaded');
    expect(native.loadSigningKey).toHaveBeenCalledTimes(1);
    expect(keys[0]!.releaseAsync).toHaveBeenCalledTimes(1);
    expect(keys[0]!.release).toHaveBeenCalledTimes(1);
  });

  it('refuses a key whose native load finished only after the delete', async () => {
    const pending = held<unknown>();
    const nativeKey = fakeSigningKey(ID);
    const { provider } = fakeNative({ loadSigningKey: () => pending.promise as never });
    const loading = provider.loadSigningKey(ID);
    await settle();
    await provider.deleteSigningKey(ID);
    pending.resolve(nativeKey);
    await expect(loading).rejects.toThrow('loadSigningKey: the key was deleted while it loaded');
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it('holds a load begun during it until it is done', async () => {
    const deleting = held<void>();
    const { native, provider } = fakeNative({ deleteSigningKey: () => deleting.promise });
    const deletion = provider.deleteSigningKey(ID);
    const loading = provider.loadSigningKey(ID);
    await settle();
    expect(native.loadSigningKey).not.toHaveBeenCalled();
    deleting.resolve();
    await deletion;
    // The fake still has the key; the native module would answer that none is stored.
    await expect(loading).resolves.toBeDefined();
    expect(native.loadSigningKey).toHaveBeenCalledTimes(1);
  });

  it('holds a load until a delete that rejects is done, then lets it run', async () => {
    const deleting = held<void>();
    let fail: (error: Error) => void = () => undefined;
    const { native, provider } = fakeNative({
      deleteSigningKey: () =>
        new Promise<void>((_resolve, reject) => {
          fail = reject;
          deleting.resolve();
        }),
    });
    const deletion = provider.deleteSigningKey(ID);
    const loading = provider.loadSigningKey(ID);
    await deleting.promise;
    expect(native.loadSigningKey).not.toHaveBeenCalled();
    fail(new Error('the Keychain failed'));
    await expect(deletion).rejects.toThrow('the Keychain failed');
    await expect(loading).resolves.toBeDefined();
  });

  it('lets a load of another id run alongside it', async () => {
    const deleting = held<void>();
    const { native, provider } = fakeNative({ deleteSigningKey: () => deleting.promise });
    const deletion = provider.deleteSigningKey(ID);
    const key = await provider.loadSigningKey(OTHER_ID);
    expect(await provider.signingKeyId(key)).toBe(OTHER_ID);
    expect(native.loadSigningKey).toHaveBeenCalledTimes(1);
    deleting.resolve();
    await deletion;
  });

  it('waits for a signature made before it', async () => {
    const { key, nativeKey, native, provider } = await withKey();
    const first = held<unknown>();
    nativeKey.sign.mockReturnValueOnce(first.promise);
    const signature = provider.sign(key, Uint8Array.of(1), new Uint8Array(0));
    const deletion = provider.deleteSigningKey(ID);
    await settle();
    expect(native.deleteSigningKey).not.toHaveBeenCalled();
    first.resolve(SIGNATURE);
    await expect(signature).resolves.toEqual(SIGNATURE);
    await deletion;
    expect(native.deleteSigningKey).toHaveBeenCalledTimes(1);
  });

  it('deletes all the same when a native release rejects, or there is no handle', async () => {
    const { nativeKey, native, provider } = await withKey();
    nativeKey.releaseAsync.mockRejectedValueOnce(new Error('native failure'));
    await provider.deleteSigningKey(ID);
    await provider.deleteSigningKey(OTHER_ID);
    expect(native.deleteSigningKey.mock.calls).toEqual([[ID], [OTHER_ID]]);
  });

  it('leaves out a handle released before it', async () => {
    const { key, nativeKey, provider } = await withKey();
    await provider.releaseSigningKey(key);
    await provider.deleteSigningKey(ID);
    expect(nativeKey.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it("passes on the native module's rejection", async () => {
    const failure = new Error('deleteSigningKey: the Keychain failed with status -25308');
    const { provider } = fakeNative({ deleteSigningKey: () => Promise.reject(failure) });
    await expect(provider.deleteSigningKey(ID)).rejects.toBe(failure);
  });

  it.each([
    ['not a string', 7, TypeError],
    ['in upper case', ID.toUpperCase(), RangeError],
  ])('rejects an id that is %s without the native module', async (_label, id, error) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider.deleteSigningKey, id)).rejects.toThrow(error);
    expect(native.deleteSigningKey).not.toHaveBeenCalled();
  });
});
