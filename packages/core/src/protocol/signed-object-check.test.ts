import { describe, expect, it } from 'vitest';
import { nodeProvider } from '../../test/node-provider';
import {
  alice,
  compositeKey,
  FLEET,
  headerFields,
  ManualClock,
  MemoryReplayStore,
  NOW,
  signedObject,
} from '../../test/signed-object.fixtures';
import { SignedObjectRejection } from './signed-object';
import {
  type ReplayStore,
  checkSignedObject,
  SignedObjectVerifier,
  SignerDirectory,
} from './signed-object-verifier';

async function setup(objectType = 'session-hello') {
  const key = await compositeKey();
  const signers = new SignerDirectory({
    rosterVersion: 1n,
    signers: [['alice', { identityPublicKey: key.publicKey, active: true }]],
  });
  const store = new MemoryReplayStore();
  const reads = { contains: 0 };
  const counting: ReplayStore = {
    contains: (replayKey, now) => {
      reads.contains++;
      return store.contains(replayKey, now);
    },
    insert: (replayKey, retainUntil, now) => store.insert(replayKey, retainUntil, now),
  };
  const verifier = new SignedObjectVerifier(
    nodeProvider,
    { fleetId: FLEET, audiences: ['worker-1'], minimumSuite: 1 },
    new ManualClock(NOW),
    counting,
  );
  const object = await signedObject(
    headerFields({ objectType, signerList: [{ signer: alice, role: 1 }] }),
    [key],
  );
  const options = { expectedObjectType: objectType, signers, highestEpochSeen: 0n };
  return { verifier, object, options, reads };
}

async function reason(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return 'accepted';
  } catch (error) {
    if (error instanceof SignedObjectRejection) return error.reason;
    throw error;
  }
}

describe('checkSignedObject', () => {
  it('checks an object type with its own verifier only when allowed', async () => {
    const { verifier, object, options } = await setup();
    await expect(verifier.check(object, options)).rejects.toThrow(RangeError);
    await expect(
      checkSignedObject(verifier, object, options, {
        replay: 'check',
        allowOwnVerifierType: false,
      }),
    ).rejects.toThrow(RangeError);
    const checked = await checkSignedObject(verifier, object, options, {
      replay: 'check',
      allowOwnVerifierType: true,
    });
    expect(checked.object.header.objectType).toBe('session-hello');
  });

  it('with replay checked, reads the store and can be committed, once', async () => {
    const { verifier, object, options, reads } = await setup();
    const mode = { replay: 'check', allowOwnVerifierType: true } as const;
    const checked = await checkSignedObject(verifier, object, options, mode);
    expect(reads.contains).toBe(1);
    await verifier.commit(checked);
    expect(await reason(checkSignedObject(verifier, object, options, mode))).toBe('replayed');
  });

  it('with replay skipped, reads nothing from the store and cannot be committed', async () => {
    const { verifier, object, options, reads } = await setup();
    const mode = { replay: 'skip', allowOwnVerifierType: true } as const;
    const checked = await checkSignedObject(verifier, object, options, mode);
    expect(await reason(verifier.commit(checked))).toBe('checked_by_another_verifier');
    // Never recorded, so a copy passes as often as it is checked.
    expect(await reason(checkSignedObject(verifier, object, options, mode))).toBe('accepted');
    expect(reads.contains).toBe(0);
  });

  it('runs every other check whatever the mode', async () => {
    const { verifier, object, options } = await setup('job-spec');
    for (const replay of ['check', 'skip'] as const) {
      const mode = { replay, allowOwnVerifierType: true };
      expect(
        await reason(
          checkSignedObject(verifier, object, { ...options, highestEpochSeen: 2n }, mode),
        ),
      ).toBe('stale_epoch');
      expect(
        await reason(
          checkSignedObject(verifier, object, { ...options, expectedObjectType: 'other' }, mode),
        ),
      ).toBe('unexpected_object_type');
    }
  });
});
