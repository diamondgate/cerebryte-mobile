import { beforeAll, describe, expect, it } from 'vitest';
import { toHex } from '../bytes';
import { contentHash, parseSignedObject } from '../protocol/signed-object';
import { SignerDirectory } from '../protocol/signed-object-verifier';
import { ManualClock, NOW } from '../../test/signed-object.fixtures';
import {
  type ThrowawayRoster,
  snapshotOf,
  throwawayRoster,
} from '../../test/session-roster.fixture';
import { type VectorProvider, vectorProvider } from '../../test/vector-provider';
import { decodeHandshakeBody, HELLO_BODY, SessionRejection } from './handshake';
import { SessionInitiator } from './initiator';

let fleet: ThrowawayRoster;
beforeAll(async () => {
  fleet = await throwawayRoster();
});

function options(crypto: VectorProvider = vectorProvider) {
  const key = fleet.keys.get('phone');
  if (!key) throw new Error('no key');
  return {
    crypto,
    identity: { id: 'phone', key: key.handle },
    responder: 'coordinator-1',
    roster: snapshotOf(fleet.document),
    clock: new ManualClock(NOW),
  };
}

/** The provider, counting the X-Wing keys it makes and releases. */
function counting() {
  const counts = { generated: 0, released: 0 };
  const crypto: VectorProvider = {
    ...vectorProvider,
    generateDecapsulationKey: async () => {
      counts.generated++;
      return vectorProvider.generateDecapsulationKey();
    },
    releaseDecapsulationKey: async (key) => {
      counts.released++;
      return vectorProvider.releaseDecapsulationKey(key);
    },
  };
  return { crypto, counts };
}

async function reason(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return 'ok';
  } catch (error) {
    if (error instanceof SessionRejection) return error.reason;
    throw error;
  }
}

describe('SessionInitiator.create', () => {
  it('signs a hello with the identity key alone, to the coordinator, for 120 s', async () => {
    const initiator = await SessionInitiator.create(options());
    const hello = parseSignedObject(initiator.hello);
    expect(hello.header).toMatchObject({
      objectType: 'session-hello',
      suite: 1,
      issuedAt: NOW,
      expiresAt: NOW + 120n,
      epoch: 1n,
      rosterVersion: 1n,
      signer: { kind: 'roster-key', id: 'phone' },
      presenceSigner: null,
      audience: 'coordinator',
    });
    expect(hello.signatures).toHaveLength(1);
    const body = decodeHandshakeBody(hello.body, HELLO_BODY);
    expect(body.responder).toBe('coordinator-1');
    expect(await vectorProvider.checkEncapsulationKey(body.public_key)).toBe(true);
    expect(toHex(initiator.sessionId)).toBe(
      toHex((await contentHash(vectorProvider, hello)).subarray(0, 16)),
    );
    expect(initiator.responder).toBe('coordinator-1');
  });

  it('makes a fresh Ki for each hello', async () => {
    const first = decodeHandshakeBody(
      parseSignedObject((await SessionInitiator.create(options())).hello).body,
      HELLO_BODY,
    );
    const second = decodeHandshakeBody(
      parseSignedObject((await SessionInitiator.create(options())).hello).body,
      HELLO_BODY,
    );
    expect(toHex(first.public_key)).not.toBe(toHex(second.public_key));
  });

  it('copies the hello it hands out', async () => {
    const initiator = await SessionInitiator.create(options());
    const hello = initiator.hello;
    hello.fill(0);
    expect(initiator.hello).not.toEqual(hello);
  });

  it('refuses as key_generation_failed when the provider cannot make Ki', async () => {
    const crypto: VectorProvider = {
      ...vectorProvider,
      generateDecapsulationKey: async () => {
        throw new Error('no key');
      },
    };
    expect(await reason(SessionInitiator.create(options(crypto)))).toBe('key_generation_failed');
  });

  it('refuses as signing_failed when the hello cannot be signed, and releases Ki', async () => {
    const { crypto, counts } = counting();
    crypto.sign = async () => {
      throw new Error('no signature');
    };
    expect(await reason(SessionInitiator.create(options(crypto)))).toBe('signing_failed');
    expect(counts).toEqual({ generated: 1, released: 1 });
  });

  it('refuses a responder or identity that is no token, and a development directory', async () => {
    await expect(SessionInitiator.create({ ...options(), responder: 'a b' })).rejects.toThrow(
      RangeError,
    );
    const base = options();
    await expect(
      SessionInitiator.create({ ...base, identity: { ...base.identity, id: '' } }),
    ).rejects.toThrow(RangeError);
    const key = fleet.keys.get('mac-1');
    if (!key) throw new Error('no key');
    const signers = new SignerDirectory({
      rosterVersion: 1n,
      signers: [],
      developmentKey: { identityPublicKey: key.publicKey, active: true },
    });
    await expect(
      SessionInitiator.create({ ...base, roster: { ...base.roster, signers } }),
    ).rejects.toThrow(RangeError);
  });

  it('releases Ki once when released, however often', async () => {
    const { crypto, counts } = counting();
    const initiator = await SessionInitiator.create(options(crypto));
    await initiator.release();
    await initiator.release();
    expect(counts).toEqual({ generated: 1, released: 1 });
  });
});
