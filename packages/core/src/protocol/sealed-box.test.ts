import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/sealed-box.json' with { type: 'json' };
import { concatBytes, fromHex, toHex } from '../bytes';
import { bytes, uuid } from '../../test/signed-object.fixtures';
import {
  type SealBinding,
  encodeSealBinding,
  parseSealedBox,
  SealedBoxRejection,
} from './sealed-box';

const objects: Record<string, string> = vector.objects;
const { opener } = vector;

interface BindingFields {
  purpose: string;
  fleet_id: string;
  signer: string;
  unique_id: string;
}

const bindingOf = (fields: BindingFields): SealBinding => ({
  purpose: fields.purpose as SealBinding['purpose'],
  fleetId: uuid(fields.fleet_id),
  signer: { kind: 'roster-key', id: fields.signer },
  uniqueId: uuid(fields.unique_id),
});

function parsed(data: Uint8Array): string {
  try {
    parseSealedBox(data);
    return 'parsed';
  } catch (error) {
    if (error instanceof SealedBoxRejection) return error.reason;
    throw error;
  }
}

describe('encodeSealBinding', () => {
  it("encodes the opener's binding as the vectors give it, byte for byte", () => {
    expect(toHex(encodeSealBinding(bindingOf(opener.binding)) ?? new Uint8Array(0))).toBe(
      opener.binding_encoding,
    );
  });

  it('encodes each purpose and signer kind into its own bytes', () => {
    const base = bindingOf(opener.binding);
    const encodings = [
      base,
      { ...base, purpose: 'enrollment-request' as const },
      { ...base, purpose: 'enrollment-response' as const },
      { ...base, signer: { kind: 'development-key' as const } },
      {
        ...base,
        signer: { kind: 'session-certificate' as const, certificateHash: new Uint8Array(32) },
      },
    ].map((binding) => toHex(encodeSealBinding(binding) ?? new Uint8Array(0)));
    expect(new Set(encodings).size).toBe(encodings.length);
    // short("cerebryte/v1/seal/enrollment-request"): 36 bytes.
    expect(encodings[1]).toMatch(/^246365726562727974652f76312f7365616c2f656e726f6c6c6d656e742d72657175657374/);
    expect(encodings[3]).toBe(
      toHex(
        concatBytes(
          fromHex('1d'),
          Uint8Array.from('cerebryte/v1/seal/job-payload', (c) => c.charCodeAt(0)),
          base.fleetId,
          Uint8Array.of(3),
          base.uniqueId,
        ),
      ),
    );
  });

  it.each([
    ['an unknown purpose', { purpose: 'job-spec' }],
    ['a purpose named like an Object property', { purpose: '__proto__' }],
    ['a 15-byte fleet id', { fleetId: new Uint8Array(15) }],
    ['a 17-byte unique id', { uniqueId: new Uint8Array(17) }],
    ['a fleet id that is no Uint8Array', { fleetId: Array.from(new Uint8Array(16)) }],
    ['a signer id that is no token', { signer: { kind: 'roster-key', id: 'node 1' } }],
    ['an empty signer id', { signer: { kind: 'roster-key', id: '' } }],
    [
      'a 31-byte certificate hash',
      { signer: { kind: 'session-certificate', certificateHash: new Uint8Array(31) } },
    ],
    ['an unknown signer kind', { signer: { kind: 'other' } }],
  ])('is null for %s', (_, change) => {
    const binding = { ...bindingOf(opener.binding), ...change } as unknown as SealBinding;
    expect(encodeSealBinding(binding)).toBeNull();
  });
});

describe('parseSealedBox', () => {
  it('reads the vector box "single"', () => {
    const data = bytes(objects.single ?? '');
    const box = parseSealedBox(data);
    expect(box.suite).toBe(1);
    expect(box.recipients).toHaveLength(1);
    const [recipient] = box.recipients;
    expect(recipient?.nodeId).toBe('node-00');
    expect(recipient?.prekeyId).toEqual(uuid('01010101-0101-0101-0101-010101010101'));
    expect(recipient?.encapsulation).toHaveLength(1120);
    expect(recipient?.wrappedKey).toHaveLength(48);
    expect(box.header).toEqual(data.subarray(0, 1205));
    expect(box.content).toEqual(data.subarray(1209));
    expect(box.content).toHaveLength(12 + 1024 + 16);
  });

  it('reads ids as bytes: node-Z before node-a', () => {
    const box = parseSealedBox(bytes(objects['byte-order'] ?? ''));
    expect(box.recipients.map((recipient) => recipient.nodeId)).toEqual(['node-Z', 'node-a']);
  });

  // Each object's structural outcome, as the cases that open it expect: a parse refusal, or a box.
  it('parses every vector object, or refuses it as the cases expect', () => {
    const structural = new Set(['invalid_sealed_payload', 'unknown_suite']);
    const expected = new Map<string, string>();
    for (const { steps } of vector.cases) {
      for (const step of steps) {
        const outcome = structural.has(step.expect) ? step.expect : 'parsed';
        expect(expected.get(step.object) ?? outcome).toBe(outcome);
        expected.set(step.object, outcome);
      }
    }
    expect([...expected.keys()].sort()).toEqual(Object.keys(objects).sort());
    for (const [name, outcome] of expected) {
      expect([name, parsed(bytes(objects[name] ?? ''))]).toEqual([name, outcome]);
    }
  });

  it('judges the suite only after the structure', () => {
    const data = bytes(objects['suite-2'] ?? '');
    expect(parsed(data)).toBe('unknown_suite');
    expect(parsed(concatBytes(data, Uint8Array.of(0)))).toBe('invalid_sealed_payload');
  });

  it('returns copies', () => {
    const data = bytes(objects.single ?? '');
    const box = parseSealedBox(data);
    data.fill(0);
    expect(box.recipients[0]?.nodeId).toBe('node-00');
    expect(box.header[0]).toBe(0);
    expect(box.header[1]).toBe(1);
  });

  it('refuses input that is not a Uint8Array', () => {
    expect(() => parseSealedBox(Array.from(bytes(objects.single ?? '')) as never)).toThrow(
      TypeError,
    );
  });
});
