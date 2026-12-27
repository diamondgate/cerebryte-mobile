// The Android module names each function it gives JavaScript, and the adapter calls each by name. A
// name that differed would leave the adapter taking the function for absent, so it would fail
// closed for good: a check that resolves false, or a call that rejects as unsupported. This holds
// the Kotlin module's names to the adapter's native interfaces.
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import { describe, expect, it } from 'vitest';

const read = (path) =>
  readFileSync(new URL(`../packages/crypto-native/${path}`, import.meta.url), 'utf8');
const adapter = read('src/provider.ts');
const kotlin = read('android/src/main/java/expo/modules/cerebrytecrypto/CerebryteCryptoModule.kt');

/** The method names the adapter's interface `name` declares, sorted. */
function declared(name) {
  const start = adapter.indexOf(`export interface ${name} `);
  if (start < 0) throw new Error(`provider.ts declares no interface ${name}`);
  const body = adapter.slice(start, adapter.indexOf('\n}\n', start));
  return [...body.matchAll(/^ {2}(\w+)\??\(/gm)].map((match) => match[1]).sort();
}

/** The names of the Function and AsyncFunction definitions in `source`, sorted. */
const defined = (source) =>
  [...source.matchAll(/\b(?:Async)?Function\("(\w+)"\)/g)].map((match) => match[1]).sort();

const [moduleBody, ...classParts] = kotlin.split(/\bClass\((\w+)::class\)/);
const classes = {};
for (let index = 0; index < classParts.length; index += 2) {
  classes[classParts[index]] = defined(classParts[index + 1]);
}

/** What Android cannot do yet. */
const SIGNING = ['deleteSigningKey', 'generateSigningKey', 'loadSigningKey'];

describe('the Android module', () => {
  it('defines every function of CryptoNativeModule but signing, and no other', () => {
    const functions = declared('CryptoNativeModule');
    expect(functions).toEqual(expect.arrayContaining(SIGNING));
    expect(defined(moduleBody)).toEqual(functions.filter((name) => !SIGNING.includes(name)));
  });

  it.each([
    ['DecapsulationKeyObject', 'NativeDecapsulationKey'],
    ['HpkeSenderObject', 'NativeHpkeSender'],
    ['HpkeRecipientObject', 'NativeHpkeRecipient'],
  ])('gives %s the methods of %s, and releaseAsync', (kotlinClass, handle) => {
    expect(classes[kotlinClass]).toEqual([...declared(handle), 'releaseAsync'].sort());
  });

  it('has no handle class but those', () => {
    expect(Object.keys(classes).sort()).toEqual([
      'DecapsulationKeyObject',
      'HpkeRecipientObject',
      'HpkeSenderObject',
    ]);
  });
});
