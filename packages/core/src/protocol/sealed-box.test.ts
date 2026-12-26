import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/sealed-box.json' with { type: 'json' };
import { concatBytes, fromHex, toHex } from '../bytes';
import type { XWingKey } from '../../test/hpke';
import { bytes, uuid } from '../../test/signed-object.fixtures';
import { vectorProvider } from '../../test/vector-provider';
import type { HpkeSender, HpkeRecipientContext } from '../crypto/provider';
import {
  type OpenOptions,
  type SealBinding,
  type SealRecipient,
  encodeSealBinding,
  openSealedBox,
  parseSealedBox,
  sealBox,
  SealedBoxRejection,
  SealingError,
  sealingErrorReasons,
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
    expect(encodings[1]).toMatch(
      /^246365726562727974652f76312f7365616c2f656e726f6c6c6d656e742d72657175657374/,
    );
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

async function opened(promise: Promise<Uint8Array>): Promise<string | Uint8Array> {
  try {
    return await promise;
  } catch (error) {
    if (error instanceof SealedBoxRejection || error instanceof SealingError) return error.reason;
    throw error;
  }
}

// As the engine's SealedBoxVectorTests: each step's box opened by the case's recipient, under the
// opener block's binding and minimum suite unless the case gives others, holding the recipient's
// prekeys from the opener block unless holds_prekey is false.
describe('sealed-box vectors', () => {
  const keys = new Map<string, XWingKey>();
  const ranCases = new Set<string>();
  const usedObjects = new Set<string>();

  async function keyFor(seed: string): Promise<XWingKey> {
    const held = keys.get(seed);
    if (held) return held;
    const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(seed));
    keys.set(seed, privateKey);
    return privateKey;
  }

  it.each(vector.cases.map((c) => [c.name, c] as const))('%s', async (name, vectorCase) => {
    const opening: {
      recipient: string;
      binding?: BindingFields;
      minimum_suite?: number;
      holds_prekey?: boolean;
    } = vectorCase.opening;
    const options: OpenOptions<XWingKey> = {
      recipient: opening.recipient,
      binding: bindingOf(opening.binding ?? opener.binding),
      minimumSuite: opening.minimum_suite ?? opener.minimum_suite,
      privateKey: async (prekeyId) => {
        if (opening.holds_prekey === false) return null;
        const prekey = opener.prekeys.find(
          (entry) =>
            entry.node === opening.recipient && toHex(uuid(entry.prekey_id)) === toHex(prekeyId),
        );
        if (!prekey) return null;
        return keyFor(prekey.seed);
      },
    };
    for (const step of vectorCase.steps) {
      const result = await opened(
        openSealedBox(vectorProvider, bytes(objects[step.object] ?? ''), options),
      );
      if (step.expect === 'opened') {
        if (!('plaintext' in step)) throw new Error(`${name}: no plaintext`);
        expect(result).toEqual(bytes(step.plaintext));
      } else {
        expect(result).toBe(step.expect);
      }
      usedObjects.add(step.object);
    }
    ranCases.add(name);
  });

  it('ran every case and used every object', () => {
    expect(vector.cases).toHaveLength(37);
    expect(ranCases).toEqual(new Set(vector.cases.map((c) => c.name)));
    expect([...usedObjects].sort()).toEqual(Object.keys(objects).sort());
  });

  // Beyond the cases, which open with four of them: each prekey opens a box that a case expects
  // opened and that lists it, to the same plaintext.
  it('opens a box with each of the 18 prekeys', async () => {
    expect(opener.prekeys).toHaveLength(18);
    const openedSteps = vector.cases.flatMap((c) =>
      c.steps.flatMap((step) => ('plaintext' in step ? [step] : [])),
    );
    for (const prekey of opener.prekeys) {
      const prekeyId = uuid(prekey.prekey_id);
      const step = openedSteps.find((candidate) =>
        parseSealedBox(bytes(objects[candidate.object] ?? '')).recipients.some(
          (entry) => entry.nodeId === prekey.node && toHex(entry.prekeyId) === toHex(prekeyId),
        ),
      );
      if (!step) throw new Error(`no opened box lists ${prekey.node}`);
      const result = await opened(
        openSealedBox(vectorProvider, bytes(objects[step.object] ?? ''), {
          recipient: prekey.node,
          binding: bindingOf(opener.binding),
          minimumSuite: opener.minimum_suite,
          privateKey: () => keyFor(prekey.seed),
        }),
      );
      expect([prekey.node, result]).toEqual([prekey.node, bytes(step.plaintext)]);
    }
  });

  it('reached every opening reason', () => {
    const reasons = new Set(vector.cases.flatMap((c) => c.steps.map((step) => step.expect)));
    expect(reasons).toEqual(
      new Set([
        'opened',
        'invalid_sealed_payload',
        'unknown_suite',
        'suite_below_floor',
        'payload_not_for_this_node',
        'prekey_not_held',
        'payload_unseal_failed',
        'invalid_payload',
      ]),
    );
  });
});

/** Throwaway X-Wing keys for nodes named by `ids`, each with its own prekey id. */
async function recipients(ids: string[]) {
  return Promise.all(
    ids.map(async (nodeId, index) => {
      const { privateKey, publicKey } = await vectorProvider.generateDecapsulationKey();
      const prekeyId = new Uint8Array(16).fill(index + 1);
      return { recipient: { nodeId, prekeyId, publicKey } satisfies SealRecipient, privateKey };
    }),
  );
}

const BINDING = bindingOf(opener.binding);
const PAYLOAD = Uint8Array.from('{"task":"build"}', (c) => c.charCodeAt(0));

function openAs(box: Uint8Array, nodeId: string, privateKey: XWingKey, binding = BINDING) {
  return opened(
    openSealedBox(vectorProvider, box, {
      recipient: nodeId,
      binding,
      minimumSuite: 1,
      privateKey: () => privateKey,
    }),
  );
}

describe('sealBox', () => {
  it.each([1, 2, 16])('seals to %d recipients, each of which opens it', async (count) => {
    const ids = Array.from(
      { length: count },
      (_, index) => `node-${String(index).padStart(2, '0')}`,
    );
    const nodes = await recipients(ids);
    const box = await sealBox(
      vectorProvider,
      PAYLOAD,
      nodes.map((node) => node.recipient),
      BINDING,
    );
    for (const node of nodes) {
      expect(await openAs(box, node.recipient.nodeId, node.privateKey)).toEqual(PAYLOAD);
    }
  });

  it('lists recipients in ascending byte order of id, whatever order they come in', async () => {
    const nodes = await recipients(['node-b', 'node-Z', 'node-a', 'node-1']);
    const box = await sealBox(
      vectorProvider,
      PAYLOAD,
      nodes.map((node) => node.recipient),
      BINDING,
    );
    const parsedBox = parseSealedBox(box);
    expect(parsedBox.recipients.map((recipient) => recipient.nodeId)).toEqual([
      'node-1',
      'node-Z',
      'node-a',
      'node-b',
    ]);
    for (const node of nodes) {
      const entry = parsedBox.recipients.find((r) => r.nodeId === node.recipient.nodeId);
      expect(entry?.prekeyId).toEqual(node.recipient.prekeyId);
      expect(await openAs(box, node.recipient.nodeId, node.privateKey)).toEqual(PAYLOAD);
    }
  });

  it.each([0, 1020, 1021, 5000])('pads %d bytes to whole buckets', async (length) => {
    const [node] = await recipients(['node-00']);
    if (!node) throw new Error('no recipient');
    const payload = new Uint8Array(length).fill(0x61);
    const box = await sealBox(vectorProvider, payload, [node.recipient], BINDING);
    const content = parseSealedBox(box).content;
    expect(content.length - 12 - 16).toBe(Math.max(1, Math.ceil((length + 4) / 1024)) * 1024);
    expect(await openAs(box, 'node-00', node.privateKey)).toEqual(payload);
  });

  it('binds the box: it opens under no other binding, and for no one else', async () => {
    const [node, other] = await recipients(['node-00', 'node-01']);
    if (!node || !other) throw new Error('no recipients');
    const box = await sealBox(vectorProvider, PAYLOAD, [node.recipient], BINDING);
    for (const binding of [
      { ...BINDING, purpose: 'enrollment-request' as const },
      { ...BINDING, fleetId: new Uint8Array(16) },
      { ...BINDING, signer: { kind: 'roster-key' as const, id: 'agent-1' } },
      { ...BINDING, uniqueId: new Uint8Array(16) },
    ]) {
      expect(await openAs(box, 'node-00', node.privateKey, binding)).toBe('payload_unseal_failed');
    }
    expect(await openAs(box, 'node-00', other.privateKey)).toBe('payload_unseal_failed');
    expect(await openAs(box, 'node-01', other.privateKey)).toBe('payload_not_for_this_node');
  });

  describe('refusals', () => {
    async function refusal(
      payload: Uint8Array,
      sealTo: SealRecipient[],
      binding: SealBinding = BINDING,
      crypto = vectorProvider,
    ) {
      return opened(sealBox(crypto, payload, sealTo, binding));
    }

    it('refuses no recipients', async () => {
      expect(await refusal(PAYLOAD, [])).toBe('no_recipients');
    });

    it('refuses 17 recipients', async () => {
      const nodes = await recipients(Array.from({ length: 17 }, (_, index) => `node-${index}`));
      expect(
        await refusal(
          PAYLOAD,
          nodes.map((node) => node.recipient),
        ),
      ).toBe('too_many_recipients');
    });

    it('refuses two prekeys of one node', async () => {
      const nodes = await recipients(['node-00', 'node-01', 'node-00']);
      expect(
        await refusal(
          PAYLOAD,
          nodes.map((node) => node.recipient),
        ),
      ).toBe('duplicate_recipient');
    });

    it('refuses a payload too large for the content length, before anything else', async () => {
      class Huge extends Uint8Array {
        override get length() {
          return 2 ** 32;
        }
      }
      expect(await refusal(new Huge(1), [])).toBe('payload_too_large');
    });

    it.each([
      ['an unknown purpose', { purpose: 'other' }],
      ['a signer id that is no token', { signer: { kind: 'roster-key', id: 'a b' } }],
      ['a fleet id of 15 bytes', { fleetId: new Uint8Array(15) }],
    ])('refuses a binding with %s', async (_, change) => {
      const nodes = await recipients(['node-00']);
      const binding = { ...BINDING, ...change } as unknown as SealBinding;
      expect(
        await refusal(
          PAYLOAD,
          nodes.map((node) => node.recipient),
          binding,
        ),
      ).toBe('invalid_binding');
    });

    it.each([['node 1'], ['node\u007f'], [''], ['n'.repeat(256)], ['nöde']])(
      'refuses the recipient id %j as sealing_failed',
      async (id) => {
        const nodes = await recipients([id]);
        expect(
          await refusal(
            PAYLOAD,
            nodes.map((node) => node.recipient),
          ),
        ).toBe('sealing_failed');
      },
    );

    it('refuses a key HPKE will not encapsulate to as sealing_failed', async () => {
      const [node] = await recipients(['node-00']);
      if (!node) throw new Error('no recipient');
      const publicKey = new Uint8Array(node.recipient.publicKey);
      publicKey.fill(0, 1184);
      expect(await refusal(PAYLOAD, [{ ...node.recipient, publicKey }])).toBe('sealing_failed');
    });

    it.each(['setupSender', 'aesGcmSeal', 'sha256', 'randomBytes'] as const)(
      'refuses as sealing_failed when the provider fails in %s',
      async (method) => {
        const nodes = await recipients(['node-00']);
        const failing = {
          ...vectorProvider,
          [method]: async () => {
            throw new Error('library fault');
          },
        };
        expect(
          await refusal(
            PAYLOAD,
            nodes.map((node) => node.recipient),
            BINDING,
            failing,
          ),
        ).toBe('sealing_failed');
      },
    );

    it('checks in the engine order', async () => {
      const nodes = await recipients(['node 1', 'node 1']);
      const many = await recipients(Array.from({ length: 17 }, () => 'node 1'));
      const bad = { ...BINDING, purpose: 'other' } as unknown as SealBinding;
      expect(
        await refusal(
          PAYLOAD,
          many.map((node) => node.recipient),
          bad,
        ),
      ).toBe('too_many_recipients');
      expect(
        await refusal(
          PAYLOAD,
          nodes.map((node) => node.recipient),
          bad,
        ),
      ).toBe('duplicate_recipient');
      expect(
        await refusal(
          PAYLOAD,
          nodes.slice(0, 1).map((node) => node.recipient),
          bad,
        ),
      ).toBe('sealing_failed');
    });

    it('covers every sealing reason', () => {
      expect(sealingErrorReasons).toEqual([
        'no_recipients',
        'too_many_recipients',
        'duplicate_recipient',
        'payload_too_large',
        'invalid_binding',
        'sealing_failed',
      ]);
    });

    it('refuses arguments of the wrong type or a prekey id that is not 16 bytes', async () => {
      const [node] = await recipients(['node-00']);
      if (!node) throw new Error('no recipient');
      await expect(
        sealBox(vectorProvider, [1] as unknown as Uint8Array, [node.recipient], BINDING),
      ).rejects.toThrow(TypeError);
      await expect(
        sealBox(vectorProvider, PAYLOAD, node.recipient as unknown as SealRecipient[], BINDING),
      ).rejects.toThrow(TypeError);
      await expect(
        sealBox(
          vectorProvider,
          PAYLOAD,
          [{ ...node.recipient, prekeyId: new Uint8Array(15) }],
          BINDING,
        ),
      ).rejects.toThrow(RangeError);
    });
  });
});

describe('sealing and opening release every HPKE context', () => {
  it('releases each sender context after its wrap, and the recipient context after opening', async () => {
    const nodes = await recipients(['node-00', 'node-01']);
    let senders = 0;
    let senderReleases = 0;
    const counting = {
      ...vectorProvider,
      async setupSender(publicKey: Uint8Array, info: Uint8Array): Promise<HpkeSender> {
        const sender = await vectorProvider.setupSender(publicKey, info);
        senders++;
        return {
          encapsulation: sender.encapsulation,
          context: {
            seal: (aad, plaintext) => sender.context.seal(aad, plaintext),
            release: async () => {
              senderReleases++;
              await sender.context.release();
            },
          },
        };
      },
    };
    const box = await sealBox(
      counting,
      PAYLOAD,
      nodes.map((node) => node.recipient),
      BINDING,
    );
    expect([senders, senderReleases]).toEqual([2, 2]);

    let recipientReleases = 0;
    const opening = {
      ...vectorProvider,
      async setupRecipient(
        key: XWingKey,
        encapsulation: Uint8Array,
        info: Uint8Array,
      ): Promise<HpkeRecipientContext> {
        const context = await vectorProvider.setupRecipient(key, encapsulation, info);
        return {
          open: (aad, ciphertext) => context.open(aad, ciphertext),
          release: async () => {
            recipientReleases++;
            await context.release();
          },
        };
      },
    };
    const [first] = nodes;
    if (!first) throw new Error('no recipient');
    const options = {
      recipient: 'node-00',
      binding: BINDING,
      minimumSuite: 1,
      privateKey: () => first.privateKey,
    };
    expect(await openSealedBox(opening, box, options)).toEqual(PAYLOAD);
    expect(
      await opened(
        openSealedBox(opening, box, {
          ...options,
          binding: { ...BINDING, uniqueId: new Uint8Array(16) },
        }),
      ),
    ).toBe('payload_unseal_failed');
    expect(recipientReleases).toBe(2);
  });
});

describe('openSealedBox options', () => {
  it.each([
    ['a recipient that is not a string', { recipient: 1 }, TypeError],
    ['a missing minimum suite', { minimumSuite: undefined }, TypeError],
    ['a minimum suite that is not a u16', { minimumSuite: 65536 }, RangeError],
    ['a fractional minimum suite', { minimumSuite: 1.5 }, RangeError],
    ['no privateKey function', { privateKey: undefined }, TypeError],
  ])('refuses %s', async (_, change, error) => {
    const options = {
      recipient: 'node-00',
      binding: BINDING,
      minimumSuite: 1,
      privateKey: () => null,
      ...change,
    } as unknown as OpenOptions<XWingKey>;
    await expect(
      openSealedBox(vectorProvider, bytes(objects.single ?? ''), options),
    ).rejects.toThrow(error);
  });

  it('takes a privateKey that answers synchronously', async () => {
    const prekey = opener.prekeys.find((entry) => entry.node === 'node-00');
    if (!prekey) throw new Error('no prekey');
    const { privateKey } = await vectorProvider.decapsulationKeyFromSeed(bytes(prekey.seed));
    const step = vector.cases.find((c) => c.name === 'single')?.steps[0];
    if (!step || !('plaintext' in step)) throw new Error('no plaintext for "single"');
    expect(await openAs(bytes(objects.single ?? ''), 'node-00', privateKey)).toEqual(
      bytes(step.plaintext),
    );
  });
});
