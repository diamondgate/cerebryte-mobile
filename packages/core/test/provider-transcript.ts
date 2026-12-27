// Test-only: records the calls the core's tests make on the test providers, with what each call
// gave, so a native provider can replay them and must give the same. Installed only when the tests
// run for `npm run vectors:native`; never exported from the package and never imported by
// production code. Bytes are standard base64.
//
// Recorded: verify, checkPublicKey, checkEncapsulationKey, sha256, sha512, aesGcmOpen,
// decapsulationKeyFromSeed, decapsulate with a key from a seed, and setupRecipient with a key from
// a seed together with every open and release on the context it sets up, in order. A call with an
// argument that is not a Uint8Array is not recorded, as a transcript cannot hold it.
import { toBase64 } from '../src/bytes';

/** One recorded call: the method, its arguments in base64, then `result` or `rejects: true`. */
export type TranscriptEntry = { readonly method: string } & Record<string, unknown>;

/** One call on a recorded recipient context, in the order the calls took effect. */
export type TranscriptStep =
  | { open: { additionalData: string; ciphertext: string }; result?: string | null; rejects?: true }
  | { release: true };

type Recorded = Record<string, (...args: unknown[]) => Promise<unknown>>;

/** The named arguments in base64, or null if any is not a Uint8Array. */
function encoded(
  names: readonly string[],
  args: readonly unknown[],
): Record<string, string> | null {
  const fields: Record<string, string> = {};
  for (const [index, name] of names.entries()) {
    const value = args[index];
    if (!(value instanceof Uint8Array)) return null;
    fields[name] = toBase64(value);
  }
  return fields;
}

/** How the call settled, as the transcript holds it: `result`, or `rejects: true`. */
async function settled<T>(
  call: Promise<T>,
  result: (value: T) => unknown,
): Promise<
  { value: T; fields: { result: unknown } } | { error: unknown; fields: { rejects: true } }
> {
  try {
    const value = await call;
    return { value, fields: { result: result(value) } };
  } catch (error) {
    return { error, fields: { rejects: true } };
  }
}

const bytesResult = (value: unknown) => (value instanceof Uint8Array ? toBase64(value) : value);

/**
 * Replaces the methods of `provider` the transcript covers with ones that call the originals and
 * append each call to `sink`. Each provider object is patched in place, so tests that imported it
 * record too; patch each object once.
 */
export function recordCalls(provider: object, sink: TranscriptEntry[]): void {
  const methods = provider as Recorded;
  /** Seeds of the keys decapsulationKeyFromSeed made, until each is released. */
  const seeds = new WeakMap<object, string>();

  const wrap = (
    method: string,
    record: (
      original: (...args: unknown[]) => Promise<unknown>,
    ) => (...args: unknown[]) => Promise<unknown>,
  ) => {
    const original = methods[method];
    if (typeof original === 'function') methods[method] = record(original.bind(provider));
  };

  /** A method whose arguments are all bytes and whose answer is a boolean or bytes. */
  const simple = (method: string, names: readonly string[]) =>
    wrap(method, (original) => async (...args) => {
      const fields = encoded(names, args);
      const outcome = await settled(original(...args), bytesResult);
      if (fields) sink.push({ method, ...fields, ...outcome.fields });
      if ('error' in outcome) throw outcome.error;
      return outcome.value;
    });

  simple('verify', ['publicKey', 'signature', 'message', 'context']);
  simple('checkPublicKey', ['publicKey']);
  simple('checkEncapsulationKey', ['publicKey']);
  simple('sha256', ['data']);
  simple('sha512', ['data']);
  simple('aesGcmOpen', ['key', 'nonce', 'ciphertext', 'additionalData']);

  wrap('decapsulationKeyFromSeed', (original) => async (seed) => {
    const fields = encoded(['seed'], [seed]);
    const outcome = await settled(original(seed), (pair) => toBase64(publicKeyOf(pair)));
    if (fields) sink.push({ method: 'decapsulationKeyFromSeed', ...fields, ...outcome.fields });
    if ('error' in outcome) throw outcome.error;
    if (fields?.seed !== undefined) seeds.set(privateKeyOf(outcome.value), fields.seed);
    return outcome.value;
  });

  wrap('releaseDecapsulationKey', (original) => async (key) => {
    if (typeof key === 'object' && key !== null) seeds.delete(key);
    return original(key);
  });

  wrap('decapsulate', (original) => async (key, encapsulation) => {
    const seed = typeof key === 'object' && key !== null ? seeds.get(key) : undefined;
    const fields = encoded(['encapsulation'], [encapsulation]);
    const outcome = await settled(original(key, encapsulation), bytesResult);
    if (seed !== undefined && fields) {
      sink.push({ method: 'decapsulate', seed, ...fields, ...outcome.fields });
    }
    if ('error' in outcome) throw outcome.error;
    return outcome.value;
  });

  wrap('setupRecipient', (original) => async (key, encapsulation, info) => {
    const seed = typeof key === 'object' && key !== null ? seeds.get(key) : undefined;
    const fields = encoded(['encapsulation', 'info'], [encapsulation, info]);
    const outcome = await settled(original(key, encapsulation, info), () => undefined);
    if (seed === undefined || !fields) {
      if ('error' in outcome) throw outcome.error;
      return outcome.value;
    }
    if ('error' in outcome) {
      sink.push({ method: 'setupRecipient', seed, ...fields, rejects: true });
      throw outcome.error;
    }
    const steps: TranscriptStep[] = [];
    sink.push({ method: 'setupRecipient', seed, ...fields, steps });
    recordContext(outcome.value as Recorded, steps);
    return outcome.value;
  });
}

/**
 * Patches a recipient context in place so each open and release appends a step. A step's place is
 * taken when the call is made, as calls on a context take effect in the order they are made.
 */
function recordContext(context: Recorded, steps: TranscriptStep[]): void {
  const open = context.open?.bind(context);
  const release = context.release?.bind(context);
  if (!open || !release) throw new TypeError('setupRecipient: not a recipient context');

  context.open = async (additionalData, ciphertext) => {
    const fields = encoded(['additionalData', 'ciphertext'], [additionalData, ciphertext]);
    const step: TranscriptStep | undefined = fields
      ? {
          open: {
            additionalData: fields.additionalData ?? '',
            ciphertext: fields.ciphertext ?? '',
          },
        }
      : undefined;
    if (step) steps.push(step);
    const outcome = await settled(open(additionalData, ciphertext), bytesResult);
    if (step) Object.assign(step, outcome.fields);
    if ('error' in outcome) throw outcome.error;
    return outcome.value;
  };

  context.release = async () => {
    steps.push({ release: true });
    return release();
  };
}

function publicKeyOf(pair: unknown): Uint8Array {
  const publicKey = (pair as { publicKey?: unknown } | null)?.publicKey;
  if (!(publicKey instanceof Uint8Array)) throw new TypeError('not a decapsulation key pair');
  return publicKey;
}

function privateKeyOf(pair: unknown): object {
  const privateKey = (pair as { privateKey?: unknown } | null)?.privateKey;
  if (typeof privateKey !== 'object' || privateKey === null) {
    throw new TypeError('not a decapsulation key pair');
  }
  return privateKey;
}
