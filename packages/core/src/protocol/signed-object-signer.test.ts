import { describe, expect, it } from 'vitest';
import vector from '../../../../spec/engine/signed-object.json' with { type: 'json' };
import {
  type NodeSigningKey,
  MLDSA_SIGNATURE_LENGTH,
  nodeProvider,
} from '../../test/node-provider';
import {
  bytes,
  FLEET,
  hex,
  ManualClock,
  MemoryReplayStore,
  NOW,
  text,
  uuid,
} from '../../test/signed-object.fixtures';
import {
  type SignedObject,
  type SignedObjectRejectionReason,
  type SignerReference,
  contentHash,
  encodeHeader,
  encodeSignedObject,
  parseSignedObject,
  SignedObjectRejection,
} from './signed-object';
import {
  type SignedObjectDraft,
  type SignerCrypto,
  signSignedObject,
} from './signed-object-signer';
import { SignedObjectVerifier, SignerDirectory } from './signed-object-verifier';

async function outcome(
  promise: Promise<unknown>,
): Promise<SignedObjectRejectionReason | 'accepted'> {
  try {
    await promise;
    return 'accepted';
  } catch (error) {
    if (error instanceof SignedObjectRejection) return error.reason;
    throw error;
  }
}

const flip = (data: Uint8Array, index: number) => {
  const copy = new Uint8Array(data);
  copy[index] = (copy[index] ?? 0) ^ 0x01;
  return copy;
};

const alice: SignerReference = { kind: 'roster-key', id: 'alice' };
const BODY = text('{"job":"build"}');
const keys = (async () => ({
  alice: await nodeProvider.generateSigningKey(),
  alicePresence: await nodeProvider.generateSigningKey(),
  bob: await nodeProvider.generateSigningKey(),
}))();

function draft(overrides: Partial<SignedObjectDraft> = {}): SignedObjectDraft {
  return {
    objectType: 'job-spec',
    fleetId: FLEET,
    issuedAt: NOW,
    expiresAt: NOW + 3600n,
    epoch: 1n,
    rosterVersion: 1n,
    signer: alice,
    presenceSigner: null,
    audience: 'worker-1',
    ...overrides,
  };
}

async function setup(expectedObjectType = 'job-spec') {
  const k = await keys;
  const publicKey = (key: NodeSigningKey) => nodeProvider.signingPublicKey(key);
  const signers = new SignerDirectory({
    rosterVersion: 1n,
    signers: [
      [
        'alice',
        {
          identityPublicKey: await publicKey(k.alice),
          presencePublicKey: await publicKey(k.alicePresence),
          active: true,
        },
      ],
      ['bob', { identityPublicKey: await publicKey(k.bob), active: true }],
    ],
  });
  const verifier = new SignedObjectVerifier(
    nodeProvider,
    { fleetId: FLEET, audiences: ['worker-1'], minimumSuite: 1 },
    new ManualClock(NOW),
    new MemoryReplayStore(),
  );
  const options = { expectedObjectType, signers, highestEpochSeen: 1n };
  return {
    verify: (encoded: Uint8Array) => verifier.verify(encoded, options),
    check: (encoded: Uint8Array) => verifier.check(encoded, options),
  };
}

/** Re-frames `object` with some parts replaced, keeping the rest byte for byte. */
const reframe = (object: SignedObject, parts: Partial<Omit<SignedObject, 'header'>>) =>
  encodeSignedObject({ ...object, ...parts });

describe('signSignedObject round trips', () => {
  it('signs what the verifier accepts, with the draft fields at protocol 1.0 and suite 1', async () => {
    const k = await keys;
    const encoded = await signSignedObject(nodeProvider, draft(), BODY, { identity: k.alice });
    const { verify } = await setup();
    const verified = await verify(encoded);
    expect(verified.signedBy).toStrictEqual([{ signer: alice, role: 'identity' }]);
    const { header, body, salt, bodyDigest } = verified.object;
    expect(header).toStrictEqual({
      ...draft(),
      protocolVersion: { major: 1, minor: 0 },
      suite: 1,
      uniqueId: header.uniqueId,
    });
    expect(header.uniqueId.length).toBe(16);
    expect(body).toStrictEqual(BODY);
    expect(bodyDigest).toStrictEqual(await nodeProvider.sha256(new Uint8Array([...salt, ...body])));
  });

  it('signs a presence slot with the presence key, which the verifier accepts', async () => {
    const k = await keys;
    const encoded = await signSignedObject(nodeProvider, draft({ presenceSigner: alice }), BODY, {
      identity: k.alice,
      presence: k.alicePresence,
    });
    const verified = await (await setup()).verify(encoded);
    expect(verified.signedBy).toStrictEqual([
      { signer: alice, role: 'identity' },
      { signer: alice, role: 'presence' },
    ]);
  });

  it('signs an empty body, and the longest object type, whose context is 255 bytes', async () => {
    const k = await keys;
    const objectType = 't'.repeat(235);
    const encoded = await signSignedObject(nodeProvider, draft({ objectType }), new Uint8Array(0), {
      identity: k.alice,
    });
    const verified = await (await setup(objectType)).verify(encoded);
    expect(verified.object.body).toStrictEqual(new Uint8Array(0));
  });

  it('draws a fresh unique id and salt for every object', async () => {
    const k = await keys;
    const sign = () => signSignedObject(nodeProvider, draft(), BODY, { identity: k.alice });
    const [a, b] = (await Promise.all([sign(), sign()])).map(parseSignedObject);
    expect(a?.header.uniqueId).not.toStrictEqual(b?.header.uniqueId);
    expect(a?.salt).not.toStrictEqual(b?.salt);
    const { verify } = await setup();
    for (const object of [a, b]) {
      if (!object) throw new Error('two objects');
      expect(await outcome(verify(encodeSignedObject(object)))).toBe('accepted');
    }
  });
});

// The vectors' signatures verify only over the engine's exact M and context, so an object rebuilt
// from a vector's fields, salt and signatures that is byte-identical and accepted proves the layout.
describe('signSignedObject against the engine vectors', () => {
  const settings = vector.verifier;
  const directory = new SignerDirectory({
    rosterVersion: BigInt(settings.roster_version),
    signers: settings.signers.map((signer) => [
      signer.id,
      {
        identityPublicKey: bytes(signer.identity_public_key),
        ...('presence_public_key' in signer && {
          presencePublicKey: bytes(signer.presence_public_key),
        }),
        active: signer.status === 'active',
        ...('expires' in signer && { expiresAt: BigInt(signer.expires) }),
      },
    ]),
  });
  const accepted = vector.cases.flatMap((c) =>
    c.steps.filter((step) => step.expect === 'accepted').map((step) => step.object),
  );
  const names = [...new Set(accepted)];

  it('has accepted vector objects to rebuild', () => {
    expect(names).toContain('valid');
    expect(names).toContain('valid-with-presence');
  });

  it.each(names)('rebuilds the vector object %s byte for byte', async (name) => {
    const encoded = bytes((vector.objects as Record<string, string>)[name] ?? '');
    const original = parseSignedObject(encoded);
    const { header } = original;
    const signatures = original.signatures.map((slot) => slot.signature);
    const random = [header.uniqueId, original.salt];
    const signed: { message: Uint8Array; context: Uint8Array }[] = [];
    const crypto: SignerCrypto<string> = {
      randomBytes: async (length) => {
        const next = random.shift();
        expect(next?.length).toBe(length);
        return next ?? new Uint8Array(0);
      },
      sha256: (data) => nodeProvider.sha256(data),
      sign: async (_key, message, context) => {
        signed.push({ message, context });
        return signatures[signed.length - 1] ?? new Uint8Array(0);
      },
    };
    const rebuilt = await signSignedObject(
      crypto,
      {
        objectType: header.objectType,
        fleetId: header.fleetId,
        issuedAt: header.issuedAt,
        expiresAt: header.expiresAt,
        epoch: header.epoch,
        rosterVersion: header.rosterVersion,
        signer: header.signer,
        presenceSigner: header.presenceSigner,
        audience: header.audience,
      },
      original.body,
      header.presenceSigner
        ? { identity: 'identity', presence: 'presence' }
        : { identity: 'identity' },
    );
    expect(hex(rebuilt)).toBe(hex(encoded));
    expect(signed).toHaveLength(signatures.length);
    for (const call of signed) {
      expect(call.message).toStrictEqual(
        new Uint8Array([...original.encodedHeader, ...original.bodyDigest]),
      );
      expect(call.context).toStrictEqual(text(`cerebryte/v1/object/${header.objectType}`));
    }
    const verifier = new SignedObjectVerifier(
      nodeProvider,
      {
        fleetId: uuid(settings.fleet_id),
        audiences: settings.audiences,
        minimumSuite: settings.minimum_suite,
        defaultMaximumLifetime: BigInt(settings.maximum_lifetime),
      },
      new ManualClock(settings.now),
      new MemoryReplayStore(),
    );
    const verified = await verifier.verify(rebuilt, {
      expectedObjectType: settings.expected_object_type,
      signers: directory,
      highestEpochSeen: BigInt(settings.highest_epoch_seen),
    });
    const step = vector.cases.flatMap((c) => c.steps).find((s) => s.object === name);
    expect(hex(await contentHash(nodeProvider, verified.object))).toBe(step?.content_hash);
  });
});

describe('signSignedObject output, tampered', () => {
  const signed = (async () => {
    const k = await keys;
    const encoded = await signSignedObject(nodeProvider, draft({ presenceSigner: alice }), BODY, {
      identity: k.alice,
      presence: k.alicePresence,
    });
    return { encoded, object: parseSignedObject(encoded) };
  })();
  const slotWith = (object: SignedObject, index: number, signature: Uint8Array) =>
    object.signatures.map((slot, i) => (i === index ? { ...slot, signature } : slot));

  it('is accepted untampered', async () => {
    const { encoded } = await signed;
    expect(await outcome((await setup()).verify(encoded))).toBe('accepted');
  });

  it.each([0, 1])('refuses a flipped byte in the ML-DSA half of slot %i', async (index) => {
    const { object } = await signed;
    const signature = object.signatures[index]?.signature ?? new Uint8Array(0);
    for (const offset of [0, 1000, MLDSA_SIGNATURE_LENGTH - 1]) {
      const tampered = reframe(object, {
        signatures: slotWith(object, index, flip(signature, offset)),
      });
      expect(await outcome((await setup()).verify(tampered))).toBe('invalid_signature');
    }
  });

  it.each([0, 1])('refuses a flipped byte in the ECDSA half of slot %i', async (index) => {
    const { object } = await signed;
    const signature = object.signatures[index]?.signature ?? new Uint8Array(0);
    // The tag, the sequence length, and the last byte of s.
    for (const offset of [
      MLDSA_SIGNATURE_LENGTH,
      MLDSA_SIGNATURE_LENGTH + 1,
      signature.length - 1,
    ]) {
      const tampered = reframe(object, {
        signatures: slotWith(object, index, flip(signature, offset)),
      });
      expect(await outcome((await setup()).verify(tampered))).toBe('invalid_signature');
    }
  });

  it('refuses a truncated or extended signature', async () => {
    const { object } = await signed;
    const signature = object.signatures[0]?.signature ?? new Uint8Array(0);
    for (const changed of [
      signature.subarray(0, -1),
      signature.subarray(0, MLDSA_SIGNATURE_LENGTH),
      new Uint8Array([...signature, 0]),
      new Uint8Array(0),
    ]) {
      const tampered = reframe(object, { signatures: slotWith(object, 0, changed) });
      expect(await outcome((await setup()).verify(tampered))).toBe('invalid_signature');
    }
  });

  it('refuses the identity and presence signatures swapped', async () => {
    const { object } = await signed;
    const [identity, presence] = object.signatures.map((slot) => slot.signature);
    if (!identity || !presence) throw new Error('two slots');
    const tampered = reframe(object, {
      signatures: slotWith({ ...object, signatures: slotWith(object, 0, presence) }, 1, identity),
    });
    expect(await outcome((await setup()).verify(tampered))).toBe('invalid_signature');
  });

  it('refuses a changed header field, with the signatures kept', async () => {
    const { object } = await signed;
    const { header } = object;
    for (const changed of [
      { ...header, uniqueId: flip(header.uniqueId, 0) },
      { ...header, issuedAt: header.issuedAt - 1n },
      { ...header, expiresAt: header.expiresAt - 1n },
      { ...header, epoch: header.epoch + 1n },
    ]) {
      const tampered = reframe(object, { encodedHeader: encodeHeader(changed) });
      expect(await outcome((await setup()).verify(tampered))).toBe('invalid_signature');
    }
  });

  it('refuses a changed body or salt as body_digest_mismatch, and a changed digest', async () => {
    const { object } = await signed;
    const { verify } = await setup();
    expect(await outcome(verify(reframe(object, { body: flip(object.body, 0) })))).toBe(
      'body_digest_mismatch',
    );
    expect(await outcome(verify(reframe(object, { body: object.body.subarray(1) })))).toBe(
      'body_digest_mismatch',
    );
    expect(await outcome(verify(reframe(object, { salt: flip(object.salt, 31) })))).toBe(
      'body_digest_mismatch',
    );
    expect(await outcome(verify(reframe(object, { bodyDigest: flip(object.bodyDigest, 0) })))).toBe(
      'invalid_signature',
    );
  });

  it('refuses the object truncated or extended', async () => {
    const { encoded } = await signed;
    const { verify } = await setup();
    expect(await outcome(verify(encoded.subarray(0, -1)))).toBe('malformed');
    expect(await outcome(verify(new Uint8Array([...encoded, 0])))).toBe('malformed');
  });

  it('refuses a signature made under another context', async () => {
    const k = await keys;
    const crypto: SignerCrypto<NodeSigningKey> = {
      ...nodeProvider,
      sign: (key, message, context) => nodeProvider.sign(key, message, flip(context, 0)),
    };
    const encoded = await signSignedObject(crypto, draft(), BODY, { identity: k.alice });
    expect(await outcome((await setup()).verify(encoded))).toBe('invalid_signature');
  });

  it('refuses an object of another type, whose context differs', async () => {
    const k = await keys;
    const encoded = await signSignedObject(
      nodeProvider,
      draft({ objectType: 'lease-request' }),
      BODY,
      {
        identity: k.alice,
      },
    );
    expect(await outcome((await setup()).verify(encoded))).toBe('unexpected_object_type');
  });

  it("refuses an object signed with another signer's key, or the identity key as presence", async () => {
    const k = await keys;
    const { verify } = await setup();
    const asAlice = await signSignedObject(nodeProvider, draft(), BODY, { identity: k.bob });
    expect(await outcome(verify(asAlice))).toBe('invalid_signature');
    const identityAsPresence = await signSignedObject(
      nodeProvider,
      draft({ presenceSigner: alice }),
      BODY,
      { identity: k.alice, presence: k.alice },
    );
    expect(await outcome(verify(identityAsPresence))).toBe('invalid_signature');
  });
});

describe('signSignedObject refusals', () => {
  const spying = () => {
    const calls: string[] = [];
    const crypto: SignerCrypto<NodeSigningKey> = {
      randomBytes: (length) => {
        calls.push('randomBytes');
        return nodeProvider.randomBytes(length);
      },
      sha256: (data) => {
        calls.push('sha256');
        return nodeProvider.sha256(data);
      },
      sign: (key, message, context) => {
        calls.push('sign');
        return nodeProvider.sign(key, message, context);
      },
    };
    return { crypto, calls };
  };

  it('needs a presence key exactly when the draft names a presence signer', async () => {
    const k = await keys;
    const { crypto, calls } = spying();
    await expect(
      signSignedObject(crypto, draft({ presenceSigner: alice }), BODY, { identity: k.alice }),
    ).rejects.toThrow(TypeError);
    await expect(
      signSignedObject(crypto, draft(), BODY, { identity: k.alice, presence: k.alicePresence }),
    ).rejects.toThrow(TypeError);
    expect(calls).toStrictEqual([]);
  });

  it.each<[string, Partial<SignedObjectDraft>]>([
    ['an object type that is not a token', { objectType: 'job spec' }],
    ['an object type of 236 bytes', { objectType: 't'.repeat(236) }],
    ['a 15-byte fleet id', { fleetId: new Uint8Array(15) }],
    ['an expiry not after issued-at', { expiresAt: NOW }],
    ['an issued-at beyond i64', { issuedAt: 2n ** 63n }],
    ['a negative epoch', { epoch: -1n }],
    ['a roster version beyond u64', { rosterVersion: 2n ** 64n }],
    ['a signer id that is not a token', { signer: { kind: 'roster-key', id: '' } }],
    ['an audience that is not a token', { audience: 'worker\u00a01' }],
  ])('refuses a draft with %s, signing nothing', async (_, overrides) => {
    const k = await keys;
    const { crypto, calls } = spying();
    await expect(
      signSignedObject(crypto, draft(overrides), BODY, { identity: k.alice }),
    ).rejects.toThrow(RangeError);
    expect(calls.filter((call) => call !== 'randomBytes')).toStrictEqual([]);
  });

  it('refuses a body that is not a Uint8Array', async () => {
    const k = await keys;
    for (const body of [BODY.buffer, Array.from(BODY), '{}']) {
      await expect(
        signSignedObject(nodeProvider, draft(), body as unknown as Uint8Array, {
          identity: k.alice,
        }),
      ).rejects.toThrow(TypeError);
    }
  });

  it.each([
    ['random bytes of the wrong length', { randomBytes: async () => new Uint8Array(15) }],
    ['a digest of the wrong length', { sha256: async () => new Uint8Array(31) }],
  ])('refuses a provider that gives %s', async (_, overrides) => {
    const k = await keys;
    const crypto: SignerCrypto<NodeSigningKey> = { ...nodeProvider, ...overrides };
    await expect(signSignedObject(crypto, draft(), BODY, { identity: k.alice })).rejects.toThrow(
      /the provider gave/,
    );
  });

  it('signs with the keys as they were when called, whatever the caller changes after', async () => {
    const k = await keys;
    const given: { identity: NodeSigningKey; presence?: NodeSigningKey } = {
      identity: k.alice,
      presence: k.alicePresence,
    };
    const result = signSignedObject(nodeProvider, draft({ presenceSigner: alice }), BODY, given);
    given.identity = k.bob;
    delete given.presence;
    const verified = await (await setup()).verify(await result);
    expect(verified.signedBy).toStrictEqual([
      { signer: alice, role: 'identity' },
      { signer: alice, role: 'presence' },
    ]);
  });

  it('signs the draft and body as they were when called, whatever the caller changes after', async () => {
    const k = await keys;
    const signer = { kind: 'roster-key' as const, id: 'alice' };
    const fleetId = new Uint8Array(FLEET);
    const body = new Uint8Array(BODY);
    const mutable = draft({ signer, presenceSigner: signer, fleetId });
    const result = signSignedObject(nodeProvider, mutable, body, {
      identity: k.alice,
      presence: k.alicePresence,
    });
    (signer as { id: string }).id = 'bob';
    fleetId.fill(0);
    body.fill(0);
    const verified = await (await setup()).verify(await result);
    expect(verified.object.header.signer).toStrictEqual(alice);
    expect(verified.object.header.fleetId).toStrictEqual(FLEET);
    expect(verified.object.body).toStrictEqual(BODY);
  });
});
