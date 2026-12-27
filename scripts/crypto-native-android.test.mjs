// The Android module names each function it gives JavaScript, and the adapter calls each by name
// with its arguments in order. A name that differed would leave the adapter taking the function for
// absent, so it would fail closed for good: a check that resolves false, or a call that rejects as
// unsupported. Arguments in another order would reach the wrong parameters: two byte arrays
// swapped, such as additional data and plaintext, would pass every type check. This holds the
// Kotlin module's names, parameters and their types to the adapter's native interfaces.
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import { describe, expect, it } from 'vitest';

const read = (path) =>
  readFileSync(new URL(`../packages/crypto-native/${path}`, import.meta.url), 'utf8');
const adapter = read('src/provider.ts');
const kotlin = read('android/src/main/java/expo/modules/cerebrytecrypto/CerebryteCryptoModule.kt');

/** The Kotlin type the module takes for each TypeScript parameter type. */
const KOTLIN_TYPES = {
  Uint8Array: 'ByteArray',
  number: 'Double',
  string: 'String',
  NativeDecapsulationKey: 'DecapsulationKeyObject',
};

/** `name: Type` pairs, comma separated, as `{ name, type }`, with `type` mapped by `types`. */
const parameters = (list, types = {}) =>
  list
    .split(',')
    .map((parameter) => parameter.trim())
    .filter(Boolean)
    .map((parameter) => {
      const [name, type] = parameter.split(':').map((part) => part.trim());
      return { name, type: types[type] ?? type };
    });

/** Each method the adapter's interface `name` declares, with its parameters, by name. */
function declared(name) {
  const start = adapter.indexOf(`export interface ${name} `);
  if (start < 0) throw new Error(`provider.ts declares no interface ${name}`);
  const body = adapter.slice(start, adapter.indexOf('\n}\n', start));
  return Object.fromEntries(
    [...body.matchAll(/^ {2}(\w+)\??\(([^)]*)\)/gm)].map((match) => [
      match[1],
      parameters(match[2], KOTLIN_TYPES),
    ]),
  );
}

/** Each Function and AsyncFunction definition in `source`, with its lambda's parameters. */
const defined = (source) =>
  Object.fromEntries(
    [
      ...source.matchAll(
        /\b(?:Async)?Function\("(\w+)"\)\s*\{(?:\s*((?:\w+\s*:\s*\w+\s*,\s*)*\w+\s*:\s*\w+)\s*->)?/g,
      ),
    ].map((match) => [match[1], parameters(match[2] ?? '')]),
  );

const [moduleBody, ...classParts] = kotlin.split(/\bClass\((\w+)::class\)/);
const classes = {};
for (let index = 0; index < classParts.length; index += 2) {
  classes[classParts[index]] = defined(classParts[index + 1]);
}

/** What Android cannot do yet. */
const SIGNING = ['deleteSigningKey', 'generateSigningKey', 'loadSigningKey'];

const sorted = (object) => Object.keys(object).sort();

describe('the Android module', () => {
  it('defines every function of CryptoNativeModule but signing, and no other', () => {
    const functions = declared('CryptoNativeModule');
    expect(sorted(functions)).toEqual(expect.arrayContaining(SIGNING));
    for (const name of SIGNING) delete functions[name];
    expect(sorted(defined(moduleBody))).toEqual(sorted(functions));
  });

  it('takes each function’s arguments in the adapter’s order, as the types it gives', () => {
    const functions = declared('CryptoNativeModule');
    const definitions = defined(moduleBody);
    for (const [name, parameters] of Object.entries(definitions)) {
      expect(parameters, name).toEqual(functions[name]);
    }
    expect(definitions.verify?.map((parameter) => parameter.name)).toEqual([
      'publicKey',
      'signature',
      'message',
      'context',
    ]);
  });

  it.each([
    ['DecapsulationKeyObject', 'NativeDecapsulationKey'],
    ['HpkeSenderObject', 'NativeHpkeSender'],
    ['HpkeRecipientObject', 'NativeHpkeRecipient'],
  ])('gives %s the methods of %s, and releaseAsync, in order', (kotlinClass, handle) => {
    const methods = { ...declared(handle), releaseAsync: [] };
    const definitions = classes[kotlinClass];
    expect(sorted(definitions)).toEqual(sorted(methods));
    for (const [name, [self, ...parameters]] of Object.entries(definitions)) {
      expect(self, `${kotlinClass}.${name} takes the handle first`).toEqual({
        name: 'handle',
        type: kotlinClass,
      });
      expect(parameters, `${kotlinClass}.${name}`).toEqual(methods[name]);
    }
  });

  it('has no handle class but those', () => {
    expect(sorted(classes)).toEqual([
      'DecapsulationKeyObject',
      'HpkeRecipientObject',
      'HpkeSenderObject',
    ]);
  });
});
