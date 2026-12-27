// The adapter over a native module with the checks, X-Wing, HPKE and AES-GCM, as on iOS.
import { concatBytes } from '@cerebryte-mobile/core';
import { describe, expect, it, vi } from 'vitest';
import { createNativeCryptoProvider, UnsupportedError } from './provider';
import type { CryptoNativeModule } from './provider';

const filled = (length: number, value: number) => new Uint8Array(length).fill(value);
const TAG = filled(16, 0x7a);

/** A fake native handle with Expo's release and the module's releaseAsync, both recorded. */
function handle<Methods extends object>(methods: Methods) {
  return {
    ...methods,
    releaseAsync: vi.fn(async (): Promise<void> => undefined),
    release: vi.fn((): void => undefined),
  };
}

const fakeKey = () =>
  handle({ publicKey: vi.fn(async (): Promise<Uint8Array> => filled(1216, 0x4b)) });
const fakeSender = () =>
  handle({
    encapsulation: vi.fn(async (): Promise<Uint8Array> => filled(1120, 0xe1)),
    seal: vi.fn(async (_additionalData: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> =>
      concatBytes(plaintext, TAG),
    ),
  });
/** Opens a ciphertext unless it starts with 0, which does not open. */
const fakeRecipient = () =>
  handle({
    open: vi.fn(
      async (_additionalData: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array | null> =>
        ciphertext[0] === 0 ? null : ciphertext.slice(0, -16),
    ),
  });

/**
 * A stand-in for the iOS module: fixed answers, every call recorded, and every handle it mints
 * kept, unless an override answers instead.
 */
function fakeNative(overrides: Partial<CryptoNativeModule> = {}) {
  const keys: ReturnType<typeof fakeKey>[] = [];
  const senders: ReturnType<typeof fakeSender>[] = [];
  const recipients: ReturnType<typeof fakeRecipient>[] = [];
  const native = {
    sha256: vi.fn(async (_data: Uint8Array) => filled(32, 0x25)),
    sha512: vi.fn(async (_data: Uint8Array) => filled(64, 0x51)),
    randomBytes: vi.fn(async (length: number) => filled(length, 0xaa)),
    elapsedMilliseconds: vi.fn(() => 0),
    checkPublicKey: vi.fn(async (_publicKey: Uint8Array) => true),
    verify: vi.fn(async (..._args: Uint8Array[]) => true),
    checkEncapsulationKey: vi.fn(async (_publicKey: Uint8Array) => true),
    generateDecapsulationKey: vi.fn(async () => {
      keys.push(fakeKey());
      return keys.at(-1)!;
    }),
    setupSender: vi.fn(async (_recipientPublicKey: Uint8Array, _info: Uint8Array) => {
      senders.push(fakeSender());
      return senders.at(-1)!;
    }),
    setupRecipient: vi.fn(async (_key: unknown, _encapsulation: Uint8Array, _info: Uint8Array) => {
      recipients.push(fakeRecipient());
      return recipients.at(-1)!;
    }),
    aesGcmSeal: vi.fn(async (_key: Uint8Array, _nonce: Uint8Array, plaintext: Uint8Array) =>
      concatBytes(plaintext, TAG),
    ),
    aesGcmOpen: vi.fn(async (_key: Uint8Array, _nonce: Uint8Array, ciphertext: Uint8Array) =>
      ciphertext.slice(0, -16),
    ),
  };
  const provider = createNativeCryptoProvider({ ...native, ...overrides });
  return { native, keys, senders, recipients, provider };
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

describe('checkPublicKey', () => {
  it('passes a copy of a 2017-byte key to the native module and gives its answer', async () => {
    const { native, provider } = fakeNative();
    const backing = filled(2019, 4);
    const key = backing.subarray(1, 2018);
    expect(await provider.checkPublicKey(key)).toBe(true);
    const passed = native.checkPublicKey.mock.calls[0]?.[0];
    expect(passed).toEqual(key);
    expect(passed?.buffer).not.toBe(backing.buffer);
    native.checkPublicKey.mockResolvedValueOnce(false);
    expect(await provider.checkPublicKey(key)).toBe(false);
  });

  it.each([
    ['2016 bytes', filled(2016, 4)],
    ['2018 bytes', filled(2018, 4)],
    ['empty', new Uint8Array(0)],
    ['not a Uint8Array', Array.from(filled(2017, 4))],
    ['missing', undefined],
  ])('resolves false for a key that is %s, without the native module', async (_label, key) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider.checkPublicKey, key)).resolves.toBe(false);
    expect(native.checkPublicKey).not.toHaveBeenCalled();
  });
});

describe('verify', () => {
  const key = filled(2017, 4);
  const message = Uint8Array.of(1, 2, 3);

  it('passes copies to the native module and gives its answer', async () => {
    const { native, provider } = fakeNative();
    const signature = filled(3309 + 71, 9);
    expect(await provider.verify(key, signature, message, Uint8Array.of(7))).toBe(true);
    const [passedKey, passedSignature, passedMessage, passedContext] =
      native.verify.mock.calls[0] ?? [];
    expect([passedKey, passedSignature, passedMessage, passedContext]).toEqual([
      key,
      signature,
      message,
      Uint8Array.of(7),
    ]);
    expect(passedSignature).not.toBe(signature);
    native.verify.mockResolvedValueOnce(false);
    expect(await provider.verify(key, signature, message, Uint8Array.of(7))).toBe(false);
  });

  it.each([
    ['the shortest DER ECDSA half', 3309 + 8, 0],
    ['the longest DER ECDSA half', 3309 + 72, 0],
    ['a context of 255 bytes', 3309 + 71, 255],
  ])('asks the native module for %s', async (_label, signatureLength, contextLength) => {
    const { native, provider } = fakeNative();
    const signature = filled(signatureLength, 9);
    expect(await provider.verify(key, signature, message, filled(contextLength, 1))).toBe(true);
    expect(native.verify).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['a key of 2016 bytes', [filled(2016, 4), filled(3380, 9), message, new Uint8Array(0)]],
    ['a key of 2018 bytes', [filled(2018, 4), filled(3380, 9), message, new Uint8Array(0)]],
    ['an ECDSA half under 8 bytes', [key, filled(3309 + 7, 9), message, new Uint8Array(0)]],
    ['an ECDSA half over 72 bytes', [key, filled(3309 + 73, 9), message, new Uint8Array(0)]],
    ['no ECDSA half', [key, filled(3309, 9), message, new Uint8Array(0)]],
    ['a context of 256 bytes', [key, filled(3380, 9), message, filled(256, 1)]],
    ['a message that is not bytes', [key, filled(3380, 9), 'message', new Uint8Array(0)]],
    ['no arguments', []],
    ['arguments of the wrong types', [null, 'x', 7, {}]],
  ])('resolves false for %s, without the native module', async (_label, args) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider.verify, ...args)).resolves.toBe(false);
    expect(native.verify).not.toHaveBeenCalled();
  });

  it.each([
    ['rejects', () => Promise.reject(new Error('native failure'))],
    ['answers a string', async () => 'true'],
    ['answers 1', async () => 1],
    ['answers nothing', async () => undefined],
  ])('resolves false when the native module %s', async (_label, answer) => {
    const { provider } = fakeNative({ verify: answer as unknown as () => Promise<boolean> });
    await expect(provider.verify(key, filled(3380, 9), message, new Uint8Array(0))).resolves.toBe(
      false,
    );
  });
});

describe('checkEncapsulationKey', () => {
  it('passes a 1216-byte key to the native module and gives its answer', async () => {
    const { native, provider } = fakeNative();
    expect(await provider.checkEncapsulationKey(filled(1216, 3))).toBe(true);
    native.checkEncapsulationKey.mockResolvedValueOnce(false);
    expect(await provider.checkEncapsulationKey(filled(1216, 3))).toBe(false);
    native.checkEncapsulationKey.mockRejectedValueOnce(new Error('native failure'));
    expect(await provider.checkEncapsulationKey(filled(1216, 3))).toBe(false);
  });

  it.each([
    ['1215 bytes', filled(1215, 3)],
    ['1217 bytes', filled(1217, 3)],
    ['not a Uint8Array', 'key'],
  ])('resolves false for a key of %s, without the native module', async (_label, key) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider.checkEncapsulationKey, key)).resolves.toBe(false);
    expect(native.checkEncapsulationKey).not.toHaveBeenCalled();
  });
});

describe('X-Wing keys', () => {
  it('gives an opaque handle to a natively minted key, and its public key', async () => {
    const { keys, provider } = fakeNative();
    const { privateKey, publicKey } = await provider.generateDecapsulationKey();
    expect(publicKey).toEqual(filled(1216, 0x4b));
    expect(Object.keys(privateKey)).toEqual([]);
    expect(keys).toHaveLength(1);
  });

  it.each([
    ['a public key of 1215 bytes', filled(1215, 0x4b)],
    ['a public key that is not bytes', 'key'],
  ])('rejects %s, and releases the native key', async (_label, answer) => {
    const key = fakeKey();
    key.publicKey.mockResolvedValue(answer as Uint8Array);
    const { provider } = fakeNative({ generateDecapsulationKey: async () => key });
    await expect(provider.generateDecapsulationKey()).rejects.toThrow(TypeError);
    expect(key.releaseAsync).toHaveBeenCalledTimes(1);
    expect(key.release).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['nothing', undefined],
    ['bytes', filled(1216, 1)],
    ['an object without release', { publicKey: async () => filled(1216, 1), releaseAsync() {} }],
  ])('rejects a native answer of %s', async (_label, answer) => {
    const { provider } = fakeNative({
      generateDecapsulationKey: async () => answer as never,
    });
    await expect(provider.generateDecapsulationKey()).rejects.toThrow(TypeError);
  });

  it('releases natively, then detaches, once however often it is released', async () => {
    const { keys, provider } = fakeNative();
    const { privateKey } = await provider.generateDecapsulationKey();
    const key = keys[0]!;
    await provider.releaseDecapsulationKey(privateKey);
    expect(key.releaseAsync).toHaveBeenCalledTimes(1);
    expect(key.release).toHaveBeenCalledTimes(1);
    expect(key.releaseAsync.mock.invocationCallOrder[0]).toBeLessThan(
      key.release.mock.invocationCallOrder[0] ?? 0,
    );
    await provider.releaseDecapsulationKey(privateKey);
    expect(key.releaseAsync).toHaveBeenCalledTimes(1);
    expect(key.release).toHaveBeenCalledTimes(1);
  });

  it('still detaches, and stays released, when the native release rejects', async () => {
    const { keys, native, provider } = fakeNative();
    const { privateKey } = await provider.generateDecapsulationKey();
    keys[0]!.releaseAsync.mockRejectedValueOnce(new Error('native failure'));
    await expect(provider.releaseDecapsulationKey(privateKey)).rejects.toThrow('native failure');
    expect(keys[0]!.release).toHaveBeenCalledTimes(1);
    await expect(
      provider.setupRecipient(privateKey, filled(1120, 1), new Uint8Array(0)),
    ).rejects.toThrow('The X-Wing key is released');
    expect(native.setupRecipient).not.toHaveBeenCalled();
  });

  it.each([
    ['an empty object', {}],
    ['a native key itself', fakeKey()],
    ['nothing', undefined],
  ])('refuses to release %s, as only the provider makes keys', async (_label, key) => {
    const { provider } = fakeNative();
    await expect(loosely(provider.releaseDecapsulationKey, key)).rejects.toThrow(TypeError);
  });

  it('refuses a key made through the constructor of one it minted', async () => {
    const { native, provider } = fakeNative();
    const { privateKey } = await provider.generateDecapsulationKey();
    const Handle = privateKey.constructor as new (chain: unknown) => object;
    const smuggled = fakeKey();
    const forged = new Handle({
      run: (step: (key: unknown) => Promise<unknown>) => step(smuggled),
      release: async () => undefined,
    });
    await expect(
      loosely(provider.setupRecipient, forged, filled(1120, 2), new Uint8Array(0)),
    ).rejects.toThrow('not a decapsulation key of this provider');
    await expect(loosely(provider.releaseDecapsulationKey, forged)).rejects.toThrow(TypeError);
    expect(native.setupRecipient).not.toHaveBeenCalled();
  });

  it('refuses a key another provider minted, and leaves it to that provider', async () => {
    const ours = fakeNative();
    const theirs = fakeNative();
    const { privateKey } = await theirs.provider.generateDecapsulationKey();
    await expect(
      ours.provider.setupRecipient(privateKey, filled(1120, 2), new Uint8Array(0)),
    ).rejects.toThrow('not a decapsulation key of this provider');
    await expect(ours.provider.releaseDecapsulationKey(privateKey)).rejects.toThrow(TypeError);
    expect(ours.native.setupRecipient).not.toHaveBeenCalled();
    expect(theirs.keys[0]!.releaseAsync).not.toHaveBeenCalled();
    await theirs.provider.setupRecipient(privateKey, filled(1120, 2), new Uint8Array(0));
    expect(theirs.native.setupRecipient).toHaveBeenCalledTimes(1);
  });
});

describe('setupSender', () => {
  it('gives the encapsulation and a context, from copies of the arguments', async () => {
    const { native, provider } = fakeNative();
    const key = filled(1216, 3);
    const sender = await provider.setupSender(key, Uint8Array.of(5));
    expect(sender.encapsulation).toEqual(filled(1120, 0xe1));
    expect(native.setupSender.mock.calls[0]).toEqual([key, Uint8Array.of(5)]);
    expect(native.setupSender.mock.calls[0]?.[0]).not.toBe(key);
  });

  it.each([
    ['a key of 1215 bytes', [filled(1215, 3), new Uint8Array(0)], RangeError],
    ['a key of 1217 bytes', [filled(1217, 3), new Uint8Array(0)], RangeError],
    ['a key that is not bytes', ['key', new Uint8Array(0)], TypeError],
    ['info that is not bytes', [filled(1216, 3), 'info'], TypeError],
  ])('rejects %s without the native module', async (_label, args, error) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider.setupSender, ...args)).rejects.toThrow(error);
    expect(native.setupSender).not.toHaveBeenCalled();
  });

  it("passes on the native module's refusal of a key", async () => {
    const failure = new Error('not a key HPKE will encapsulate to');
    const { provider } = fakeNative({ setupSender: () => Promise.reject(failure) });
    await expect(provider.setupSender(filled(1216, 3), new Uint8Array(0))).rejects.toBe(failure);
  });

  it('rejects an encapsulation that is not 1120 bytes, and releases the native context', async () => {
    const sender = fakeSender();
    sender.encapsulation.mockResolvedValue(filled(1119, 1));
    const { provider } = fakeNative({ setupSender: async () => sender });
    await expect(provider.setupSender(filled(1216, 3), new Uint8Array(0))).rejects.toThrow(
      TypeError,
    );
    expect(sender.releaseAsync).toHaveBeenCalledTimes(1);
    expect(sender.release).toHaveBeenCalledTimes(1);
  });
});

describe('a sending context', () => {
  async function sending() {
    const fake = fakeNative();
    const { context } = await fake.provider.setupSender(filled(1216, 3), new Uint8Array(0));
    return { ...fake, context, native: fake.senders[0]! };
  }

  it('seals copies, and checks the answer is the plaintext and a tag long', async () => {
    const { context, native } = await sending();
    const plaintext = Uint8Array.of(1, 2, 3);
    expect(await context.seal(Uint8Array.of(9), plaintext)).toEqual(concatBytes(plaintext, TAG));
    expect(native.seal.mock.calls[0]).toEqual([Uint8Array.of(9), plaintext]);
    expect(native.seal.mock.calls[0]?.[1]).not.toBe(plaintext);
    native.seal.mockResolvedValueOnce(filled(18, 0));
    await expect(context.seal(new Uint8Array(0), plaintext)).rejects.toThrow(TypeError);
  });

  it('rejects arguments that are not bytes without the native module', async () => {
    const { context, native } = await sending();
    await expect(loosely(context.seal, 'aad', Uint8Array.of(1))).rejects.toThrow(TypeError);
    await expect(loosely(context.seal, Uint8Array.of(1), [1])).rejects.toThrow(TypeError);
    expect(native.seal).not.toHaveBeenCalled();
  });

  it('seals one at a time, in the order the calls are made', async () => {
    const { context, native } = await sending();
    const first = held<Uint8Array>();
    native.seal.mockReturnValueOnce(first.promise);
    const seals = [
      context.seal(Uint8Array.of(1), Uint8Array.of(1)),
      context.seal(Uint8Array.of(2), Uint8Array.of(2)),
    ];
    await settle();
    expect(native.seal).toHaveBeenCalledTimes(1);
    first.resolve(concatBytes(Uint8Array.of(1), TAG));
    await Promise.all(seals);
    expect(native.seal.mock.calls.map(([aad]) => aad[0])).toEqual([1, 2]);
  });

  it('releases after the calls made before it, and rejects every later seal', async () => {
    const { context, native } = await sending();
    const first = held<Uint8Array>();
    native.seal.mockReturnValueOnce(first.promise);
    const seal = context.seal(new Uint8Array(0), Uint8Array.of(1));
    const release = context.release();
    await settle();
    expect(native.releaseAsync).not.toHaveBeenCalled();
    first.resolve(concatBytes(Uint8Array.of(1), TAG));
    await expect(seal).resolves.toHaveLength(17);
    await release;
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
    expect(native.release).toHaveBeenCalledTimes(1);
    await expect(context.seal(new Uint8Array(0), Uint8Array.of(1))).rejects.toThrow(
      'The HPKE context is released',
    );
    await context.release();
    expect(native.seal).toHaveBeenCalledTimes(1);
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
  });

  // A native fault: the native seal used a sequence number, so the context cannot go on in step.
  it('releases the context when a native seal answers the wrong length', async () => {
    const { context, native } = await sending();
    const first = held<Uint8Array>();
    native.seal.mockReturnValueOnce(first.promise);
    const seals = [
      context.seal(new Uint8Array(0), Uint8Array.of(1)),
      context.seal(new Uint8Array(0), Uint8Array.of(2)),
    ];
    first.resolve(filled(18, 0));
    await expect(seals[0]).rejects.toThrow('seal: the native module did not return 17 bytes');
    await expect(seals[1]).rejects.toThrow('The HPKE context is released');
    expect(native.seal).toHaveBeenCalledTimes(1);
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
    expect(native.release).toHaveBeenCalledTimes(1);
    await context.release();
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it('carries on after a seal the native module rejects', async () => {
    const { context, native } = await sending();
    native.seal.mockRejectedValueOnce(new Error('sequence used up'));
    await expect(context.seal(new Uint8Array(0), Uint8Array.of(1))).rejects.toThrow(
      'sequence used up',
    );
    await expect(context.seal(new Uint8Array(0), Uint8Array.of(1))).resolves.toHaveLength(17);
  });
});

describe('setupRecipient', () => {
  async function withKey() {
    const fake = fakeNative();
    const { privateKey } = await fake.provider.generateDecapsulationKey();
    return { ...fake, privateKey };
  }

  it('passes the native key and copies of the arguments', async () => {
    const { keys, native, privateKey, provider } = await withKey();
    const encapsulation = filled(1120, 2);
    await provider.setupRecipient(privateKey, encapsulation, Uint8Array.of(5));
    expect(native.setupRecipient.mock.calls[0]).toEqual([keys[0], encapsulation, Uint8Array.of(5)]);
    expect(native.setupRecipient.mock.calls[0]?.[1]).not.toBe(encapsulation);
  });

  it.each([
    ['an encapsulation of 1119 bytes', filled(1119, 2), RangeError],
    ['an encapsulation of 1121 bytes', filled(1121, 2), RangeError],
    ['an encapsulation that is not bytes', 'encapsulation', TypeError],
  ])('rejects %s without the native module', async (_label, encapsulation, error) => {
    const { native, privateKey, provider } = await withKey();
    await expect(
      loosely(provider.setupRecipient, privateKey, encapsulation, new Uint8Array(0)),
    ).rejects.toThrow(error);
    expect(native.setupRecipient).not.toHaveBeenCalled();
  });

  it('rejects a key the provider did not make', async () => {
    const { native, provider } = fakeNative();
    await expect(
      loosely(provider.setupRecipient, fakeKey(), filled(1120, 2), new Uint8Array(0)),
    ).rejects.toThrow(TypeError);
    expect(native.setupRecipient).not.toHaveBeenCalled();
  });

  it("passes on the native module's refusal of an encapsulation", async () => {
    const { native, privateKey, provider } = await withKey();
    native.setupRecipient.mockRejectedValueOnce(new Error('refused by CryptoKit'));
    await expect(
      provider.setupRecipient(privateKey, filled(1120, 0), new Uint8Array(0)),
    ).rejects.toThrow('refused by CryptoKit');
  });

  it("holds the key's release until a setup made before it is done", async () => {
    const { keys, native, privateKey, provider } = await withKey();
    const setup = held<ReturnType<typeof fakeRecipient>>();
    native.setupRecipient.mockReturnValueOnce(setup.promise);
    const context = provider.setupRecipient(privateKey, filled(1120, 2), new Uint8Array(0));
    const release = provider.releaseDecapsulationKey(privateKey);
    await settle();
    expect(keys[0]!.releaseAsync).not.toHaveBeenCalled();
    setup.resolve(fakeRecipient());
    await context;
    await release;
    expect(keys[0]!.releaseAsync).toHaveBeenCalledTimes(1);
    await expect(
      provider.setupRecipient(privateKey, filled(1120, 2), new Uint8Array(0)),
    ).rejects.toThrow('The X-Wing key is released');
    expect(native.setupRecipient).toHaveBeenCalledTimes(1);
  });
});

describe('a receiving context', () => {
  async function receiving() {
    const fake = fakeNative();
    const { privateKey } = await fake.provider.generateDecapsulationKey();
    const context = await fake.provider.setupRecipient(
      privateKey,
      filled(1120, 2),
      Uint8Array.of(5),
    );
    return { ...fake, context, native: fake.recipients[0]! };
  }

  it('opens copies, and checks the plaintext is a tag shorter', async () => {
    const { context, native } = await receiving();
    const ciphertext = concatBytes(Uint8Array.of(1, 2), TAG);
    expect(await context.open(Uint8Array.of(9), ciphertext)).toEqual(Uint8Array.of(1, 2));
    expect(native.open.mock.calls[0]).toEqual([Uint8Array.of(9), ciphertext]);
    expect(native.open.mock.calls[0]?.[1]).not.toBe(ciphertext);
    native.open.mockResolvedValueOnce(Uint8Array.of(1));
    await expect(context.open(new Uint8Array(0), ciphertext)).rejects.toThrow(TypeError);
  });

  it('resolves null for what the native module could not open', async () => {
    const { context } = await receiving();
    expect(await context.open(new Uint8Array(0), concatBytes(Uint8Array.of(0), TAG))).toBeNull();
    expect(await context.open(new Uint8Array(0), Uint8Array.of(0))).toBeNull();
    expect(await context.open(new Uint8Array(0), concatBytes(Uint8Array.of(3), TAG))).toEqual(
      Uint8Array.of(3),
    );
  });

  // A native fault: the native open moved the sequence, so the context cannot go on in step.
  it('releases the context when a native open answers the wrong length', async () => {
    const { context, native } = await receiving();
    const first = held<Uint8Array | null>();
    native.open.mockReturnValueOnce(first.promise);
    const ciphertext = concatBytes(Uint8Array.of(1, 2), TAG);
    const opens = [
      context.open(new Uint8Array(0), ciphertext),
      context.open(new Uint8Array(0), ciphertext),
    ];
    first.resolve(Uint8Array.of(1));
    await expect(opens[0]).rejects.toThrow('open: the native module did not return 2 bytes');
    await expect(opens[1]).rejects.toThrow('The HPKE context is released');
    expect(native.open).toHaveBeenCalledTimes(1);
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
    expect(native.release).toHaveBeenCalledTimes(1);
  });

  it('still releases the context when that native release rejects', async () => {
    const { context, native } = await receiving();
    native.open.mockResolvedValueOnce(Uint8Array.of(1));
    native.releaseAsync.mockRejectedValueOnce(new Error('native failure'));
    const ciphertext = concatBytes(Uint8Array.of(1, 2), TAG);
    await expect(context.open(new Uint8Array(0), ciphertext)).rejects.toThrow(TypeError);
    expect(native.release).toHaveBeenCalledTimes(1);
    await expect(context.open(new Uint8Array(0), ciphertext)).rejects.toThrow(
      'The HPKE context is released',
    );
  });

  it('rejects arguments that are not bytes without the native module', async () => {
    const { context, native } = await receiving();
    await expect(loosely(context.open, Uint8Array.of(1), 'ciphertext')).rejects.toThrow(TypeError);
    expect(native.open).not.toHaveBeenCalled();
  });

  it('opens one at a time, in the order the calls are made', async () => {
    const { context, native } = await receiving();
    const first = held<Uint8Array | null>();
    native.open.mockReturnValueOnce(first.promise);
    const opens = [
      context.open(Uint8Array.of(1), concatBytes(Uint8Array.of(1), TAG)),
      context.open(Uint8Array.of(2), concatBytes(Uint8Array.of(2), TAG)),
    ];
    await settle();
    expect(native.open).toHaveBeenCalledTimes(1);
    first.resolve(null);
    expect(await Promise.all(opens)).toEqual([null, Uint8Array.of(2)]);
    expect(native.open.mock.calls.map(([aad]) => aad[0])).toEqual([1, 2]);
  });

  it('releases after the calls made before it, and rejects every later open', async () => {
    const { context, native } = await receiving();
    const open = context.open(new Uint8Array(0), concatBytes(Uint8Array.of(1), TAG));
    await context.release();
    await expect(open).resolves.toEqual(Uint8Array.of(1));
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
    expect(native.release).toHaveBeenCalledTimes(1);
    await expect(
      context.open(new Uint8Array(0), concatBytes(Uint8Array.of(1), TAG)),
    ).rejects.toThrow('The HPKE context is released');
    await context.release();
    expect(native.open).toHaveBeenCalledTimes(1);
    expect(native.releaseAsync).toHaveBeenCalledTimes(1);
  });

  it('outlives the release of its key', async () => {
    const fake = fakeNative();
    const { privateKey } = await fake.provider.generateDecapsulationKey();
    const context = await fake.provider.setupRecipient(
      privateKey,
      filled(1120, 2),
      new Uint8Array(0),
    );
    await fake.provider.releaseDecapsulationKey(privateKey);
    expect(await context.open(new Uint8Array(0), concatBytes(Uint8Array.of(4), TAG))).toEqual(
      Uint8Array.of(4),
    );
  });
});

describe.each(['aesGcmSeal', 'aesGcmOpen'] as const)('%s', (method) => {
  const key = filled(32, 1);
  const nonce = filled(12, 2);
  const input = filled(19, 3);
  const argsFor = (overrides: unknown[] = []) =>
    [key, nonce, input, Uint8Array.of(4)].map((value, index) => overrides[index] ?? value);

  it('passes copies to the native module and checks the length of its answer', async () => {
    const { native, provider } = fakeNative();
    const answer = await loosely(provider[method], ...argsFor());
    expect(answer).toHaveLength(method === 'aesGcmSeal' ? 19 + 16 : 19 - 16);
    expect(native[method].mock.calls[0]).toEqual(argsFor());
    expect(native[method].mock.calls[0]?.[0]).not.toBe(key);
    native[method].mockResolvedValueOnce(filled(1, 0));
    await expect(loosely(provider[method], ...argsFor())).rejects.toThrow(TypeError);
  });

  it.each([
    ['a key of 31 bytes', [filled(31, 1)], RangeError],
    ['a key of 33 bytes', [filled(33, 1)], RangeError],
    ['a nonce of 11 bytes', [undefined, filled(11, 2)], RangeError],
    ['a nonce of 13 bytes', [undefined, filled(13, 2)], RangeError],
    ['a key that is not bytes', ['key'], TypeError],
    ['data that is not bytes', [undefined, undefined, undefined, 'aad'], TypeError],
  ])('rejects %s without the native module', async (_label, overrides, error) => {
    const { native, provider } = fakeNative();
    await expect(loosely(provider[method], ...argsFor(overrides))).rejects.toThrow(error);
    expect(native[method]).not.toHaveBeenCalled();
  });

  it("passes on the native module's rejection", async () => {
    const failure = new Error('refused by CryptoKit');
    const { provider } = fakeNative({ [method]: () => Promise.reject(failure) });
    await expect(loosely(provider[method], ...argsFor())).rejects.toBe(failure);
  });
});

describe('aesGcmOpen', () => {
  it('rejects a ciphertext shorter than the tag without the native module', async () => {
    const { native, provider } = fakeNative();
    await expect(
      provider.aesGcmOpen(filled(32, 1), filled(12, 2), filled(15, 3), new Uint8Array(0)),
    ).rejects.toThrow(RangeError);
    expect(native.aesGcmOpen).not.toHaveBeenCalled();
  });
});

describe('signing', () => {
  it.each(['generateSigningKey', 'signingPublicKey', 'sign'] as const)(
    '%s rejects as unsupported',
    async (method) => {
      const { provider } = fakeNative();
      await expect(loosely(provider[method], Uint8Array.of(1))).rejects.toBeInstanceOf(
        UnsupportedError,
      );
    },
  );
});
