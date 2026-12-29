import { beforeAll, describe, expect, it } from 'vitest';
import { toBase64, toHex } from '../bytes';
import { contentHash, parseSignedObject } from '../protocol/signed-object';
import { signSignedObject } from '../protocol/signed-object-signer';
import { SignerDirectory } from '../protocol/signed-object-verifier';
import {
  compositeKey,
  headerFields,
  ManualClock,
  MemoryReplayStore,
  NOW,
  unsignedObject,
} from '../../test/signed-object.fixtures';
import { SessionClock } from '../../test/session-clock';
import { SessionResponder } from '../../test/session-responder';
import {
  type ThrowawayRoster,
  snapshotOf,
  throwawayRoster,
} from '../../test/session-roster.fixture';
import { type VectorProvider, vectorProvider } from '../../test/vector-provider';
import { parseFrame, sealFrame } from './frame';
import {
  ACCEPT_BODY,
  decodeHandshakeBody,
  encodeFinishBody,
  encodeHelloBody,
  HELLO_BODY,
  i2rInfo,
  type ResponderService,
  responderServices,
  serviceNotHeld,
  servicePermission,
  SessionRejection,
  sessionRejectionReasons,
  transcriptHash,
} from './handshake';
import { SessionInitiator } from './initiator';
import type { SessionRequest, SessionResponse } from './message';

const REQUEST: SessionRequest = {
  method: 'GET',
  path: '/jobs',
  contentType: null,
  body: new Uint8Array(0),
};
const RESPONSE: SessionResponse = { status: 204, contentType: null, body: new Uint8Array(0) };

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
    clock: new SessionClock(NOW),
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

/**
 * The coordinator of the throwaway roster, or `id` for `service`, as a responder with a store of
 * its own.
 */
function responderFor(
  id = 'coordinator-1',
  document = fleet.document,
  service: ResponderService = 'coordinator',
) {
  const key = fleet.keys.get(id);
  if (!key) throw new Error(`no key for ${id}`);
  return new SessionResponder({
    crypto: vectorProvider,
    identity: { id, key: key.handle },
    service,
    roster: snapshotOf(document),
    clock: new ManualClock(NOW),
    replayStore: new MemoryReplayStore(),
  });
}

async function helloOf(initiator: SessionInitiator<unknown, unknown>) {
  const hello = parseSignedObject(initiator.hello);
  return {
    helloHash: await contentHash(vectorProvider, hello),
    initiator: 'phone',
    ki: decodeHandshakeBody(hello.body, HELLO_BODY).public_key,
  };
}

describe('SessionInitiator.accept', () => {
  it('opens a session that carries requests, once the responder took its finish', async () => {
    const initiator = await SessionInitiator.create(options());
    const pending = await responderFor().accept(initiator.hello);
    const { session, finish } = await initiator.accept(pending.accept);
    expect(parseFrame(finish).header).toEqual({
      type: 'finish',
      sessionId: initiator.sessionId,
      counter: 0,
    });
    const responder = await pending.finish(finish);
    const request = await session.seal(REQUEST);
    expect(parseFrame(request).header.counter).toBe(1);
    expect(await responder.open(request)).toEqual({ kind: 'request', request: REQUEST });
    const response = await responder.seal(RESPONSE);
    expect(await session.open(response)).toEqual({ kind: 'response', response: RESPONSE });
  });

  it('takes the first accept that passes, of any number at once, and no other', async () => {
    const initiator = await SessionInitiator.create(options());
    const pending = await responderFor().accept(initiator.hello);
    const results = await Promise.all(
      [1, 2, 3, 4].map(() => reason(initiator.accept(pending.accept))),
    );
    expect(results.filter((result) => result === 'ok')).toHaveLength(1);
    expect(results.filter((result) => result === 'pending_ended')).toHaveLength(3);
  });

  it('releases Ki once, when an accept passes', async () => {
    const { crypto, counts } = counting();
    const initiator = await SessionInitiator.create(options(crypto));
    const pending = await responderFor().accept(initiator.hello);
    expect(counts.released).toBe(0);
    await initiator.accept(pending.accept);
    expect(counts.released).toBe(1);
    await initiator.release();
    expect(counts.released).toBe(1);
  });

  it('keeps Ki through refused accepts, so the genuine one still opens', async () => {
    const initiator = await SessionInitiator.create(options());
    const responder = responderFor();
    const hello = await helloOf(initiator);
    const refusals: [Record<string, unknown>, string][] = [
      [{ encapsulation: toBase64(new Uint8Array(1119)) }, 'invalid_encapsulation'],
      [{ encapsulation: toBase64(new Uint8Array(1120)) }, 'invalid_encapsulation'],
      [{ public_key: toBase64(new Uint8Array(1216)) }, 'invalid_public_key'],
      [{ hello_hash: toBase64(new Uint8Array(32)) }, 'transcript_mismatch'],
      [{ encapsulation: null }, 'malformed_body'],
    ];
    for (const [extras, expected] of refusals) {
      const forged = await responder.answer(hello, extras);
      expect(await reason(initiator.accept(forged.accept))).toBe(expected);
    }
    const genuine = await responderFor().accept(initiator.hello);
    expect(await reason(initiator.accept(genuine.accept))).toBe('ok');
  });

  it('refuses an accept after the handshake was released', async () => {
    const initiator = await SessionInitiator.create(options());
    const pending = await responderFor().accept(initiator.hello);
    await initiator.release();
    expect(await reason(initiator.accept(pending.accept))).toBe('pending_ended');
  });

  it('refuses an accept of another suite than the hello as suite_mismatch', async () => {
    // A hello of suite 2, which only the initiator's own record of it carries: its signature is
    // never checked here, and the accept, of suite 1, passes every check before the suite's.
    const ki = await vectorProvider.generateDecapsulationKey();
    const hello = await unsignedObject(
      headerFields({
        suite: 2,
        objectType: 'session-hello',
        audience: 'coordinator',
        signerList: [{ signer: { kind: 'roster-key', id: 'phone' }, role: 1 }],
        expiresAt: NOW + 120n,
      }),
      encodeHelloBody('coordinator-1', ki.publicKey),
    );
    const initiator = await SessionInitiator.fromSignedHello(hello, ki, options());
    const accept = await responderFor().answer({
      helloHash: await contentHash(vectorProvider, parseSignedObject(hello)),
      initiator: 'phone',
      ki: ki.publicKey,
    });
    expect(await reason(initiator.accept(accept.accept))).toBe('suite_mismatch');
  });

  it('refuses an accept signed by the development key', async () => {
    const initiator = await SessionInitiator.create(options());
    const devKey = await compositeKey();
    const accept = await signSignedObject(
      vectorProvider,
      {
        objectType: 'session-accept',
        fleetId: snapshotOf(fleet.document).fleetId,
        issuedAt: NOW,
        expiresAt: NOW + 120n,
        epoch: 1n,
        rosterVersion: 1n,
        signer: { kind: 'development-key' },
        presenceSigner: null,
        audience: 'phone',
      },
      encodeHelloBody('coordinator-1', new Uint8Array(1216)),
      { identity: devKey.handle },
    );
    expect(await reason(initiator.accept(accept))).toBe('development_signer_not_accepted');
  });

  it('refuses an accept signed under a newer roster as roster_stale, keeping Ki', async () => {
    const initiator = await SessionInitiator.create(options());
    const newer = { ...fleet.document, version: 2 };
    const stale = await responderFor('coordinator-1', newer).answer(await helloOf(initiator));
    expect(await reason(initiator.accept(stale.accept))).toBe('roster_stale');
    const current = await responderFor().accept(initiator.hello);
    expect(await reason(initiator.accept(current.accept))).toBe('ok');
  });

  it('refuses an accept of an epoch the initiator has seen pass as stale_epoch', async () => {
    const base = options();
    const initiator = await SessionInitiator.create({
      ...base,
      roster: snapshotOf(fleet.document, { highestEpochSeen: 2n }),
    });
    const accept = await responderFor().answer(await helloOf(initiator));
    expect(await reason(initiator.accept(accept.accept))).toBe('stale_epoch');
  });

  it('refuses an accept by a node that does not hold node.route', async () => {
    const initiator = await SessionInitiator.create({ ...options(), responder: 'mac-1' });
    const pending = await responderFor('mac-1').accept(initiator.hello);
    expect(await reason(initiator.accept(pending.accept))).toBe('responder_not_routing');
  });

  it('refuses an accept by another responder than the hello named', async () => {
    const initiator = await SessionInitiator.create(options());
    const accept = await responderFor('mac-1').answer(await helloOf(initiator));
    expect(await reason(initiator.accept(accept.accept))).toBe('responder_mismatch');
  });

  it('refuses as sealing_failed when the i2r context cannot be set up, releasing the r2i one', async () => {
    let failing = true;
    let releases = 0;
    const crypto: VectorProvider = {
      ...vectorProvider,
      setupSender: async (key, info) => {
        if (failing) throw new Error('library fault');
        return vectorProvider.setupSender(key, info);
      },
      setupRecipient: async (key, encapsulation, info) => {
        const context = await vectorProvider.setupRecipient(key, encapsulation, info);
        return {
          open: (aad, ciphertext) => context.open(aad, ciphertext),
          release: () => {
            releases++;
            return context.release();
          },
        };
      },
    };
    const initiator = await SessionInitiator.create(options(crypto));
    const pending = await responderFor().accept(initiator.hello);
    expect(await reason(initiator.accept(pending.accept))).toBe('sealing_failed');
    expect(releases).toBe(1);
    // Ki was kept, so the same accept passes once the library recovers.
    failing = false;
    expect(await reason(initiator.accept(pending.accept))).toBe('ok');
  });
});

describe('the clock offset an accept shows', () => {
  it('is the responder clock less the initiator, from the accept and the monotonic span', async () => {
    const base = options();
    const clock = new SessionClock(NOW);
    clock.milliseconds += 400;
    const initiator = await SessionInitiator.create({ ...base, clock });
    // The responder's clock is 45 s ahead; the accept takes 20 ms to come back, during which the
    // initiator's wall clock steps 60 s, which moves nothing.
    const key = fleet.keys.get('coordinator-1');
    if (!key) throw new Error('no key');
    const responder = new SessionResponder({
      crypto: vectorProvider,
      identity: { id: 'coordinator-1', key: key.handle },
      roster: snapshotOf(fleet.document),
      clock: new ManualClock(NOW + 45n),
      replayStore: new MemoryReplayStore(),
    });
    const pending = await responder.accept(initiator.hello);
    clock.elapsed += 20;
    clock.milliseconds += 60_000;
    const { clockOffset } = await initiator.accept(pending.accept);
    expect(clockOffset).toEqual({ offsetSeconds: 45n, boundSeconds: 1n });
  });
});

describe('the maximum age an accept states', () => {
  it.each([1, 3600, 86_400])('takes %s s', async (maxAge) => {
    const initiator = await SessionInitiator.create(options());
    const accept = await responderFor().answer(await helloOf(initiator), {
      max_age_seconds: maxAge,
    });
    expect((await initiator.accept(accept.accept)).maxAgeSeconds).toBe(maxAge);
  });

  it('is null when the accept states none', async () => {
    const initiator = await SessionInitiator.create(options());
    const pending = await responderFor().accept(initiator.hello);
    expect((await initiator.accept(pending.accept)).maxAgeSeconds).toBeNull();
  });

  it.each([
    ['0', 0, 'malformed_body'],
    ['86401', 86_401, 'malformed_body'],
    ['-1', -1, 'malformed_body'],
    ['2^53', 2 ** 53, 'malformed_body'],
    ['a string', '3600', 'malformed_body'],
    ['true', true, 'malformed_body'],
    ['null', null, 'unknown_field'],
  ])('refuses %s, keeping Ki', async (_, maxAge, expected) => {
    const initiator = await SessionInitiator.create(options());
    const hello = await helloOf(initiator);
    const refused = await responderFor().answer(hello, { max_age_seconds: maxAge });
    expect(await reason(initiator.accept(refused.accept))).toBe(expected);
    const genuine = await responderFor().answer(hello);
    expect(await reason(initiator.accept(genuine.accept))).toBe('ok');
  });

  it('checks it before the hello hash, as the engine does', async () => {
    const initiator = await SessionInitiator.create(options());
    const accept = await responderFor().answer(await helloOf(initiator), {
      max_age_seconds: 0,
      hello_hash: toBase64(new Uint8Array(32)),
    });
    expect(await reason(initiator.accept(accept.accept))).toBe('malformed_body');
  });
});

/** An initiator of `service` to `responder`, as `phone`. */
function initiatorTo(responder: string, service?: ResponderService, crypto?: VectorProvider) {
  return SessionInitiator.create({ ...options(crypto), responder, ...(service && { service }) });
}

/**
 * A finish frame answering `accept` for `initiator`'s hello, sealed as the initiator seals one,
 * whose session-finish `phone` signs addressed to `audience`.
 */
async function finishFrameTo(
  audience: string,
  initiator: SessionInitiator<unknown, unknown>,
  accept: Uint8Array,
): Promise<Uint8Array> {
  const key = fleet.keys.get('phone');
  if (!key) throw new Error('no key');
  const acceptObject = parseSignedObject(accept);
  const acceptHash = await contentHash(vectorProvider, acceptObject);
  const helloHash = await contentHash(vectorProvider, parseSignedObject(initiator.hello));
  const kr = decodeHandshakeBody(acceptObject.body, ACCEPT_BODY).public_key;
  const sender = await vectorProvider.setupSender(kr, i2rInfo(helloHash, acceptHash));
  const finish = await signSignedObject(
    vectorProvider,
    {
      objectType: 'session-finish',
      fleetId: snapshotOf(fleet.document).fleetId,
      issuedAt: NOW,
      expiresAt: NOW + 120n,
      epoch: 1n,
      rosterVersion: 1n,
      signer: { kind: 'roster-key', id: 'phone' },
      presenceSigner: null,
      audience,
    },
    encodeFinishBody(
      await transcriptHash(vectorProvider, helloHash, acceptHash, sender.encapsulation),
    ),
    { identity: key.handle },
  );
  const frame = await sealFrame(
    sender.context,
    { type: 'finish', sessionId: initiator.sessionId, counter: 0 },
    finish,
    sender.encapsulation,
  );
  if (!frame) throw new Error('the finish did not seal');
  return frame;
}

// As the engine's handshake tests of services (session.md, "Routed sessions").
describe('the service a session is opened with', () => {
  it('addresses a model session to its gateway, which opens it', async () => {
    const initiator = await initiatorTo('gateway-1', 'model');
    expect(initiator.service).toBe('model');
    const hello = parseSignedObject(initiator.hello);
    expect(hello.header.audience).toBe('gateway-1');
    expect(decodeHandshakeBody(hello.body, HELLO_BODY).responder).toBe('gateway-1');
    const pending = await responderFor('gateway-1', fleet.document, 'model').accept(
      initiator.hello,
    );
    const { session, finish } = await initiator.accept(pending.accept);
    const responder = await pending.finish(finish);
    expect(await responder.open(await session.seal(REQUEST))).toEqual({
      kind: 'request',
      request: REQUEST,
    });
    expect(await session.open(await responder.seal(RESPONSE))).toEqual({
      kind: 'response',
      response: RESPONSE,
    });
  });

  it("keeps the hello's audience for the finish when the caller's options change", async () => {
    const opts = { ...options(), responder: 'gateway-1', service: 'model' as const };
    const initiator = await SessionInitiator.create(opts);
    // A caller that reuses its options object for another session cannot move this one.
    Object.assign(opts, { service: 'coordinator', responder: 'coordinator-1' });
    const pending = await responderFor('gateway-1', fleet.document, 'model').accept(
      initiator.hello,
    );
    const { finish } = await initiator.accept(pending.accept);
    await pending.finish(finish);
  });

  it('is the coordinator unless named', async () => {
    const initiator = await SessionInitiator.create(options());
    expect(initiator.service).toBe('coordinator');
    expect(parseSignedObject(initiator.hello).header.audience).toBe('coordinator');
    expect(servicePermission('coordinator')).toBe('node.route');
    expect(servicePermission('model')).toBe('node.model.serve');
    expect(serviceNotHeld('coordinator')).toBe('responder_not_routing');
    expect(serviceNotHeld('model')).toBe('responder_not_serving');
    expect(sessionRejectionReasons).toContain('responder_not_serving');
  });

  it("refuses an accept by a node without the service's permission", async () => {
    // For the model service, a node holding neither permission, and one that routes.
    for (const node of ['mac-1', 'coordinator-1']) {
      const initiator = await initiatorTo(node, 'model');
      const pending = await responderFor(node, fleet.document, 'model').accept(initiator.hello);
      expect(await reason(initiator.accept(pending.accept)), node).toBe('responder_not_serving');
    }
    // For the coordinator, a gateway, which does not hold node.route.
    const toGateway = await initiatorTo('gateway-1');
    const pending = await responderFor('gateway-1').accept(toGateway.hello);
    expect(await reason(toGateway.accept(pending.accept))).toBe('responder_not_routing');
  });

  it("is answered only at its own service's audience", async () => {
    const toCoordinator = await initiatorTo('gateway-1');
    expect(
      await reason(responderFor('gateway-1', fleet.document, 'model').accept(toCoordinator.hello)),
    ).toBe('wrong_audience');
    const routedToCoordinator = await initiatorTo('coordinator-1', 'model');
    expect(await reason(responderFor().accept(routedToCoordinator.hello))).toBe('wrong_audience');
    const routedToWorker = await initiatorTo('mac-1', 'model');
    expect(
      await reason(responderFor('gateway-1', fleet.document, 'model').accept(routedToWorker.hello)),
    ).toBe('wrong_audience');
  });

  it("refuses a finish addressed to another service's audience", async () => {
    const cases: [ResponderService, string, string][] = [
      ['model', 'gateway-1', 'coordinator'],
      ['coordinator', 'coordinator-1', 'gateway-1'],
    ];
    for (const [service, responder, wrong] of cases) {
      const initiator = await initiatorTo(responder, service);
      const respond = () =>
        responderFor(responder, fleet.document, service).accept(initiator.hello);
      const refused = await respond();
      const frame = await finishFrameTo(wrong, initiator, refused.accept);
      expect(await reason(refused.finish(frame)), service).toBe('wrong_audience');
      // The same frame addressed to the hello's own audience opens.
      const right = service === 'model' ? responder : 'coordinator';
      const opened = await respond();
      const genuine = await finishFrameTo(right, initiator, opened.accept);
      expect(await reason(opened.finish(genuine)), service).toBe('ok');
    }
  });

  it('refuses a routed service to a responder named coordinator, making and signing nothing', async () => {
    for (const service of responderServices.filter((name) => name !== 'coordinator')) {
      const { crypto, counts } = counting();
      let signatures = 0;
      crypto.sign = async (...args) => {
        signatures++;
        return vectorProvider.sign(...args);
      };
      expect(await reason(initiatorTo('coordinator', service, crypto)), service).toBe(
        'responder_not_serving',
      );
      expect(counts).toEqual({ generated: 0, released: 0 });
      expect(signatures).toBe(0);
    }
    expect((await initiatorTo('coordinator')).service).toBe('coordinator');
  });

  it('refuses a service there is not', async () => {
    const service = 'gateway' as ResponderService;
    await expect(initiatorTo('gateway-1', service)).rejects.toThrow(RangeError);
  });
});
