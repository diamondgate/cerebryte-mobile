import { beforeAll, describe, expect, it } from 'vitest';
import { NOW } from '../../test/signed-object.fixtures';
import { SessionClock } from '../../test/session-clock';
import { type Fault, FakeCoordinator } from '../../test/session-responder';
import {
  type RosterDocument,
  type ThrowawayRoster,
  FakeSessionRoster,
  snapshotOf,
  throwawayRoster,
} from '../../test/session-roster.fixture';
import { type VectorProvider, vectorProvider } from '../../test/vector-provider';
import {
  type ClientSessionEnd,
  type EndedSession,
  type OpenedSession,
  ClientFailure,
  clientSessionEnds,
  SessionClient,
} from './client';
import type { SessionRequest, SessionResponse } from './message';

let fleet: ThrowawayRoster;
beforeAll(async () => {
  fleet = await throwawayRoster();
});

const request = (path: string): SessionRequest => ({
  method: 'GET',
  path,
  contentType: null,
  body: new Uint8Array(0),
});
const { setTimeout } = globalThis as unknown as {
  setTimeout(callback: (value: unknown) => void, ms: number): unknown;
};
const tick = () => new Promise((resolve) => setTimeout(resolve, 1));
const text = (response: SessionResponse) => String.fromCharCode(...response.body);

/** The keys and contexts the client's provider made and released. */
function counting(base: VectorProvider = vectorProvider) {
  const counts = { keys: 0, keysReleased: 0, contexts: 0, contextsReleased: 0 };
  const released = () => {
    counts.contextsReleased++;
  };
  const crypto: VectorProvider = {
    ...base,
    generateDecapsulationKey: async () => {
      counts.keys++;
      return base.generateDecapsulationKey();
    },
    releaseDecapsulationKey: async (key) => {
      counts.keysReleased++;
      return base.releaseDecapsulationKey(key);
    },
    setupSender: async (key, info) => {
      const sender = await base.setupSender(key, info);
      counts.contexts++;
      const { context } = sender;
      return {
        encapsulation: sender.encapsulation,
        context: {
          seal: (aad, plaintext) => context.seal(aad, plaintext),
          release: () => {
            released();
            return context.release();
          },
        },
      };
    },
    setupRecipient: async (key, encapsulation, info) => {
      const context = await base.setupRecipient(key, encapsulation, info);
      counts.contexts++;
      return {
        open: (aad, ciphertext) => context.open(aad, ciphertext),
        release: () => {
          released();
          return context.release();
        },
      };
    },
  };
  return { crypto, counts };
}

/** `document` with `change` made to a copy. */
function edited(document: RosterDocument, change: (copy: RosterDocument) => void): RosterDocument {
  const copy = JSON.parse(JSON.stringify(document)) as RosterDocument;
  change(copy);
  return copy;
}

interface Setup {
  document?: RosterDocument;
  coordinatorDocument?: RosterDocument;
  crypto?: VectorProvider;
  /** The coordinator's clock less the client's, in seconds. */
  skew?: number;
  handle?: (request: SessionRequest) => SessionResponse;
  onSessionOpened?: (session: OpenedSession) => void;
  /** The maximum age each accept states, if any. */
  maxAgeSeconds?: unknown;
  reopenMarginSeconds?: number;
}

function setup(options: Setup = {}) {
  const document = options.document ?? fleet.document;
  const phone = fleet.keys.get('phone');
  const coordinatorKey = fleet.keys.get('coordinator-1');
  if (!phone || !coordinatorKey) throw new Error('no key');
  const clock = new SessionClock(NOW);
  const roster = new FakeSessionRoster(snapshotOf(document));
  const coordinator = new FakeCoordinator({
    crypto: vectorProvider,
    identity: { id: 'coordinator-1', key: coordinatorKey.handle },
    roster: snapshotOf(options.coordinatorDocument ?? document),
    // The coordinator's clock moves with the client's.
    clock: { now: () => clock.now() + (options.skew ?? 0) * 1000 },
    ...(options.handle ? { handle: options.handle } : {}),
    ...('maxAgeSeconds' in options
      ? { acceptExtras: { max_age_seconds: options.maxAgeSeconds } }
      : {}),
  });
  const { crypto, counts } = counting(options.crypto);
  const opened: OpenedSession[] = [];
  const ended: EndedSession[] = [];
  const client = new SessionClient({
    crypto,
    identity: { id: 'phone', key: phone.handle },
    roster,
    carrier: coordinator,
    clock,
    ...(options.reopenMarginSeconds === undefined
      ? {}
      : { reopenMarginSeconds: options.reopenMarginSeconds }),
    onSessionOpened: (session) => {
      opened.push(session);
      options.onSessionOpened?.(session);
    },
    onSessionEnded: (session) => ended.push(session),
  });
  return { client, coordinator, roster, clock, counts, opened, ended };
}

/** The ClientFailure `promise` rejects with. */
async function failureOf(promise: Promise<unknown>): Promise<ClientFailure> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof ClientFailure) return error;
    throw error;
  }
  throw new Error('no failure');
}

/** Every key and context the client made is released, but those of `open` sessions. */
function expectReleased(counts: ReturnType<typeof counting>['counts'], open = 0) {
  expect(counts.keysReleased).toBe(counts.keys);
  expect(counts.contexts - counts.contextsReleased).toBe(2 * open);
}

const OPENING = ['responder', 'hello', 'finish'];

describe('SessionClient, opening', () => {
  it('opens a session on the first request, and carries the next in it', async () => {
    const { client, coordinator, opened, counts } = setup();
    expect(text(await client.send(request('/one')))).toBe('/one');
    expect(text(await client.send(request('/two')))).toBe('/two');
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'request']);
    expect(opened).toHaveLength(1);
    expect(opened[0]).toMatchObject({
      responder: 'coordinator-1',
      rosterVersion: 1n,
      epoch: 1n,
      acceptedUnderDevelopmentKey: false,
    });
    expect(opened[0]?.sessionId).toMatch(/^[0-9a-f]{32}$/);
    expectReleased(counts, 1);
  });

  it('reports the clock offset the handshake showed', async () => {
    const { client, opened } = setup({ skew: 45 });
    await client.send(request('/'));
    expect(opened[0]).toMatchObject({ clockOffsetSeconds: 45n, clockOffsetBoundSeconds: 1n });
  });

  it('opens nothing on a stale roster the directory cannot refresh', async () => {
    const { client, coordinator, roster } = setup();
    roster.stale = true;
    roster.current = false;
    expect((await failureOf(client.send(request('/')))).reason).toBe('client_roster_stale');
    expect(coordinator.calls).toEqual([]);
  });

  it('refreshes a stale roster first, and opens', async () => {
    const { client, coordinator, roster } = setup();
    roster.stale = true;
    await client.send(request('/'));
    expect(roster.refreshes).toBe(1);
    expect(coordinator.calls).toEqual([...OPENING, 'request']);
  });

  it('refuses a hint that does not route after one refresh, sending nothing to it', async () => {
    const { client, coordinator, roster } = setup();
    coordinator.hint = 'mac-1';
    const failure = await failureOf(client.send(request('/')));
    expect(failure.detail).toEqual({ kind: 'responder_not_routing', responder: 'mac-1' });
    expect(roster.refreshes).toBe(1);
    expect(coordinator.calls).toEqual(['responder']);
  });

  it('opens to a hint the refreshed roster lists as routing', async () => {
    const unbound = edited(fleet.document, (copy) => {
      const coordinator = copy.identities.find((identity) => identity.id === 'coordinator-1');
      if (coordinator) coordinator.bindings = [];
    });
    const { client, coordinator, roster } = setup({
      document: unbound,
      coordinatorDocument: fleet.document,
    });
    roster.updates.push(snapshotOf(fleet.document));
    await client.send(request('/'));
    expect(roster.refreshes).toBe(1);
    expect(coordinator.calls).toEqual([...OPENING, 'request']);
  });

  it('refuses when the roster went stale while the hint was in flight', async () => {
    const { client, coordinator, roster } = setup();
    roster.current = false;
    let answer = () => {};
    coordinator.fault('responder', {
      kind: 'delay',
      until: new Promise<void>((resolve) => {
        answer = resolve;
      }),
    });
    const sending = failureOf(client.send(request('/')));
    while (coordinator.calls.length === 0) await tick();
    roster.stale = true;
    answer();
    expect((await sending).reason).toBe('client_roster_stale');
    expect(coordinator.calls).toEqual(['responder']);
  });

  it('catches up once on a hello refused stale_epoch', async () => {
    const { client, coordinator, roster, counts } = setup();
    coordinator.fault('hello', { kind: 'refuse', status: 409, reason: 'stale_epoch' });
    await client.send(request('/'));
    expect(roster.refreshes).toBe(1);
    expect(coordinator.calls).toEqual(['responder', 'hello', ...OPENING, 'request']);
    expectReleased(counts, 1);
  });

  it('refuses a hello refused stale_epoch twice', async () => {
    const { client, coordinator, roster, counts } = setup();
    for (let i = 0; i < 2; i++) {
      coordinator.fault('hello', { kind: 'refuse', status: 409, reason: 'stale_epoch' });
    }
    const failure = await failureOf(client.send(request('/')));
    expect(failure.detail).toEqual({
      kind: 'refused',
      problem: { status: 409, reason: 'stale_epoch' },
    });
    expect(roster.refreshes).toBe(1);
    expectReleased(counts);
  });

  it('catches up once on an accept signed under a newer roster', async () => {
    const newer = { ...fleet.document, version: 2 };
    const { client, coordinator, roster, counts, opened } = setup({ coordinatorDocument: newer });
    roster.updates.push(snapshotOf(newer));
    await client.send(request('/'));
    expect(roster.refreshes).toBe(1);
    expect(coordinator.calls).toEqual(['responder', 'hello', ...OPENING, 'request']);
    expect(opened[0]?.rosterVersion).toBe(2n);
    expectReleased(counts, 1);
  });

  it('refuses an accept signed under a newer roster once caught up', async () => {
    const newer = { ...fleet.document, version: 2 };
    const { client, coordinator, roster, counts } = setup({ coordinatorDocument: newer });
    const failure = await failureOf(client.send(request('/')));
    expect(failure.detail).toEqual({ kind: 'handshake', reason: 'roster_stale' });
    expect(roster.refreshes).toBe(1);
    expect(coordinator.calls).toEqual(['responder', 'hello', 'responder', 'hello']);
    expectReleased(counts);
  });

  it('shakes hands once more when the finish finds its pending session gone', async () => {
    const { client, coordinator, counts } = setup();
    coordinator.fault('finish', { kind: 'refuse', status: 401, reason: 'session_unknown' });
    await client.send(request('/'));
    expect(coordinator.calls).toEqual([...OPENING, ...OPENING, 'request']);
    expectReleased(counts, 1);
  });

  it('refuses a finish answered session_unknown twice', async () => {
    const { client, coordinator, counts } = setup();
    for (let i = 0; i < 2; i++) {
      coordinator.fault('finish', { kind: 'refuse', status: 401, reason: 'session_unknown' });
    }
    expect((await failureOf(client.send(request('/')))).reason).toBe('session_unknown');
    expect(coordinator.calls).toEqual([...OPENING, ...OPENING]);
    expectReleased(counts);
  });

  it('fails to open when the coordinator refuses or cannot be reached, releasing every key', async () => {
    const { client, coordinator, counts } = setup();
    coordinator.fault('hello', { kind: 'refuse', status: 403, reason: 'not_authorized' });
    expect((await failureOf(client.send(request('/')))).reason).toBe('not_authorized');
    coordinator.fault('hello', { kind: 'unsent' });
    expect((await failureOf(client.send(request('/')))).reason).toBe('coordinator_unreachable');
    coordinator.fault('finish', { kind: 'lost' });
    expect((await failureOf(client.send(request('/')))).reason).toBe('coordinator_unreachable');
    coordinator.fault('responder', { kind: 'refuse', status: 503, reason: 'coordinator_busy' });
    expect((await failureOf(client.send(request('/')))).reason).toBe('coordinator_busy');
    expectReleased(counts);
  });

  it('ignores a callback that throws', async () => {
    const { client } = setup({
      onSessionOpened: () => {
        throw new Error('callback');
      },
    });
    expect(text(await client.send(request('/')))).toBe('/');
  });
});

describe('SessionClient, turns (property 8)', () => {
  it('carries concurrent requests one at a time, in the order they were made', async () => {
    const { client, coordinator, opened } = setup();
    let answerFirst = () => {};
    coordinator.fault('request', {
      kind: 'delay',
      until: new Promise<void>((resolve) => {
        answerFirst = resolve;
      }),
    });
    const paths = Array.from({ length: 8 }, (_, i) => `/request/${i}`);
    const sends = paths.map((path) => client.send(request(path)));
    // While the first is unanswered, the other seven wait their turn and reach nothing.
    while (!coordinator.calls.includes('request')) await tick();
    for (let i = 0; i < 5; i++) await tick();
    expect(coordinator.calls).toEqual([...OPENING, 'request']);
    answerFirst();
    const responses = await Promise.all(sends);
    expect(responses.map(text)).toEqual(paths);
    expect(coordinator.requests).toEqual(paths);
    expect(coordinator.mostInFlight).toBe(1);
    expect(opened).toHaveLength(1);
    expect(coordinator.calls).toEqual([...OPENING, ...paths.map(() => 'request')]);
  });

  it('keeps the turn across a failure, and the next request opens a new session', async () => {
    const { client, coordinator } = setup();
    coordinator.fault('request', { kind: 'lost' });
    const [first, second] = await Promise.allSettled([
      client.send(request('/first')),
      client.send(request('/second')),
    ]);
    expect(first.status).toBe('rejected');
    expect(second).toMatchObject({ status: 'fulfilled' });
    expect(coordinator.requests).toEqual(['/first', '/second']);
    expect(coordinator.mostInFlight).toBe(1);
  });
});

describe('SessionClient, roster changes before a request', () => {
  const changes: [ClientSessionEnd, (copy: RosterDocument) => void][] = [
    [
      'roster_entry_changed',
      (copy) => {
        const coordinator = copy.identities.find((identity) => identity.id === 'coordinator-1');
        if (coordinator) coordinator.relay = ['relay-1'];
      },
    ],
    [
      'epoch_changed',
      (copy) => {
        copy.epoch = 2;
      },
    ],
  ];

  it.each(changes)('closes and opens a new session on %s', async (end, change) => {
    const { client, coordinator, roster, ended, counts } = setup();
    await client.send(request('/before'));
    const changed = snapshotOf(edited(fleet.document, change));
    roster.held = changed;
    coordinator.adopt(changed);
    expect(text(await client.send(request('/after')))).toBe('/after');
    expect(ended.map((session) => session.reason)).toEqual([end]);
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close', ...OPENING, 'request']);
    expect(coordinator.openSessions).toBe(1);
    expectReleased(counts, 1);
  });

  it('closes the session when its responder stops routing, and opens none to it', async () => {
    const { client, coordinator, roster, ended, counts } = setup();
    await client.send(request('/before'));
    // The role edited, not the entry: the responder's entry is as it was at the handshake.
    roster.held = snapshotOf(
      edited(fleet.document, (copy) => {
        const role = copy.roles.find((candidate) => candidate.name === 'coordinator');
        if (role) role.grants = [];
      }),
    );
    const failure = await failureOf(client.send(request('/after')));
    expect(failure.detail).toEqual({ kind: 'responder_not_routing', responder: 'coordinator-1' });
    expect(ended.map((session) => session.reason)).toEqual(['responder_not_routing']);
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close', 'responder']);
    expectReleased(counts);
  });

  it('closes the session when the roster stays past the bound', async () => {
    const { client, coordinator, roster, ended, counts } = setup();
    await client.send(request('/before'));
    roster.stale = true;
    roster.current = false;
    expect((await failureOf(client.send(request('/after')))).reason).toBe('client_roster_stale');
    expect(ended.map((session) => session.reason)).toEqual(['client_roster_stale']);
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close']);
    expectReleased(counts);
    roster.current = true;
    await client.send(request('/later'));
    expect(coordinator.calls.slice(-4)).toEqual([...OPENING, 'request']);
  });

  it('keeps the session through a refresh that changes nothing of it', async () => {
    const { client, coordinator, roster, ended } = setup();
    await client.send(request('/before'));
    roster.held = snapshotOf({ ...fleet.document, version: 2 });
    await client.send(request('/after'));
    expect(ended).toEqual([]);
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'request']);
  });
});

interface Row {
  fault: Fault;
  /** What the client throws. */
  failure: { reason: string; retry?: 'same-bytes' | null };
  /** How the session ended. */
  end: ClientSessionEnd;
  /** Whether the request reached the coordinator's handler. */
  carried: boolean;
}

describe('SessionClient, outcomes: a request is never sent again', () => {
  const rows: [string, Row][] = [
    [
      'a close that opens',
      {
        fault: { kind: 'close' },
        failure: { reason: 'outcome_unknown', retry: 'same-bytes' },
        end: 'peer_closed',
        carried: false,
      },
    ],
    [
      'a frame that does not open',
      {
        fault: { kind: 'garble' },
        failure: { reason: 'outcome_unknown', retry: 'same-bytes' },
        end: 'frame_rejected',
        carried: true,
      },
    ],
    [
      'a refusal as session_unknown',
      {
        fault: { kind: 'refuse', status: 401, reason: 'session_unknown' },
        failure: { reason: 'outcome_unknown', retry: 'same-bytes' },
        end: 'session_unknown',
        carried: false,
      },
    ],
    [
      'a refusal as frame_refused',
      {
        fault: { kind: 'refuse', status: 400, reason: 'frame_refused' },
        failure: { reason: 'outcome_unknown', retry: 'same-bytes' },
        end: 'frame_rejected',
        carried: false,
      },
    ],
    [
      'a refusal as frame_rejected',
      {
        fault: { kind: 'refuse', status: 400, reason: 'frame_rejected' },
        failure: { reason: 'outcome_unknown', retry: 'same-bytes' },
        end: 'frame_rejected',
        carried: false,
      },
    ],
    [
      'a refusal for a reason a frame is refused for',
      {
        fault: { kind: 'refuse', status: 400, reason: 'counter_out_of_order' },
        failure: { reason: 'outcome_unknown', retry: 'same-bytes' },
        end: 'frame_rejected',
        carried: false,
      },
    ],
    [
      'no frame for a request (204)',
      {
        fault: { kind: 'no_frame' },
        failure: { reason: 'outcome_unknown', retry: null },
        end: 'unreachable',
        carried: true,
      },
    ],
    [
      'any other refusal',
      {
        fault: { kind: 'refuse', status: 503, reason: 'coordinator_busy' },
        failure: { reason: 'outcome_unknown', retry: null },
        end: 'exchange_refused',
        carried: false,
      },
    ],
    [
      'an answer lost on the way back',
      {
        fault: { kind: 'lost' },
        failure: { reason: 'outcome_unknown', retry: null },
        end: 'unreachable',
        carried: true,
      },
    ],
    [
      'a call that certainly never left (RequestNotSent)',
      {
        fault: { kind: 'unsent' },
        failure: { reason: 'coordinator_unreachable' },
        end: 'unreachable',
        carried: false,
      },
    ],
  ];

  it.each(rows)('%s', async (_, row) => {
    const { client, coordinator, ended, counts } = setup();
    await client.send(request('/before'));
    coordinator.fault('request', row.fault);
    const failure = await failureOf(client.send(request('/once')));
    expect(failure.reason).toBe(row.failure.reason);
    if (row.failure.retry !== undefined) {
      expect(failure.detail).toMatchObject({ kind: 'outcome_unknown', retry: row.failure.retry });
    }
    // Sent once, or not at all, and never again; the session ends with no close.
    const sent = row.fault.kind === 'unsent' ? 0 : 1;
    expect(coordinator.calls).toEqual([...OPENING, 'request', ...Array(sent).fill('request')]);
    expect(coordinator.requests).toEqual(row.carried ? ['/before', '/once'] : ['/before']);
    expect(ended.map((session) => session.reason)).toEqual([row.end]);
    expectReleased(counts);
    // The next request opens a new session.
    expect(text(await client.send(request('/next')))).toBe('/next');
    expect(coordinator.calls.slice(-4)).toEqual([...OPENING, 'request']);
  });

  it('wraps the failure the outcome is unknown for', async () => {
    const { client, coordinator } = setup();
    await client.send(request('/before'));
    coordinator.fault('request', { kind: 'refuse', status: 503, reason: 'coordinator_busy' });
    const failure = await failureOf(client.send(request('/once')));
    if (failure.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
    expect(failure.detail.failure.detail).toEqual({
      kind: 'refused',
      problem: { status: 503, reason: 'coordinator_busy' },
    });
  });

  it('answers a response of any status as it is, roster_changed included', async () => {
    const body = Uint8Array.from('{"reason":"roster_changed"}', (c) => c.charCodeAt(0));
    const { client, coordinator, ended } = setup({
      handle: () => ({ status: 409, contentType: 'application/json', body }),
    });
    expect(await client.send(request('/'))).toEqual({
      status: 409,
      contentType: 'application/json',
      body,
    });
    expect(ended).toEqual([]);
    expect(coordinator.calls).toEqual([...OPENING, 'request']);
  });

  it('fails a request it cannot seal, sending nothing, and keeps the session', async () => {
    const { client, coordinator, ended } = setup();
    await client.send(request('/before'));
    const failure = await failureOf(client.send({ ...request('/'), method: 'get' }));
    expect(failure.detail).toEqual({ kind: 'frame', failure: { kind: 'invalid_message' } });
    await client.send(request('/after'));
    expect(ended).toEqual([]);
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'request']);
  });

  it('ends a session that cannot seal, sending nothing, and opens a new one next', async () => {
    // A provider fault while sealing ends the session, as 2^32 frames sealed (frame_limit) does,
    // before anything left: the request fails once, unsent, and is not carried in another.
    let failing = false;
    const sealing: VectorProvider = {
      ...vectorProvider,
      setupSender: async (key, info) => {
        const sender = await vectorProvider.setupSender(key, info);
        const { context } = sender;
        return {
          encapsulation: sender.encapsulation,
          context: {
            seal: (aad, plaintext) => {
              if (failing) throw new Error('library fault');
              return context.seal(aad, plaintext);
            },
            release: () => context.release(),
          },
        };
      },
    };
    const { client, coordinator, ended, counts } = setup({ crypto: sealing });
    await client.send(request('/before'));
    failing = true;
    const failure = await failureOf(client.send(request('/once')));
    expect(failure.detail).toEqual({ kind: 'frame', failure: { kind: 'ended', end: 'closed' } });
    expect(ended.map((session) => session.reason)).toEqual(['closed']);
    expect(coordinator.calls).toEqual([...OPENING, 'request']);
    expectReleased(counts);
    failing = false;
    await client.send(request('/next'));
    expect(coordinator.calls.slice(-4)).toEqual([...OPENING, 'request']);
    expect(coordinator.requests).toEqual(['/before', '/next']);
  });
});

describe('SessionClient.close', () => {
  it('sends close once, and refuses every later request', async () => {
    const { client, coordinator, ended, counts } = setup();
    await client.send(request('/'));
    await client.close();
    await client.close();
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close']);
    expect(coordinator.openSessions).toBe(0);
    expect(ended.map((session) => session.reason)).toEqual(['closed']);
    expect((await failureOf(client.send(request('/')))).reason).toBe('client_closed');
    expect(coordinator.calls).toHaveLength(5);
    expectReleased(counts);
  });

  it('sends nothing with no session open', async () => {
    const { client, coordinator } = setup();
    await client.close();
    expect(coordinator.calls).toEqual([]);
    expect((await failureOf(client.send(request('/')))).reason).toBe('client_closed');
  });

  it('waits its turn behind a request in flight', async () => {
    const { client, coordinator } = setup();
    let release = () => {};
    coordinator.fault('request', {
      kind: 'delay',
      until: new Promise<void>((resolve) => {
        release = resolve;
      }),
    });
    const sending = client.send(request('/'));
    const closing = client.close();
    while (!coordinator.calls.includes('request')) await tick();
    await tick();
    release();
    expect(text(await sending)).toBe('/');
    await closing;
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close']);
  });
});

describe('ClientSessionEnd', () => {
  it('has the engine client labels, unique', () => {
    expect(new Set(clientSessionEnds).size).toBe(clientSessionEnds.length);
    expect(clientSessionEnds.every((end) => /^[a-z][a-z0-9_]{0,63}$/.test(end))).toBe(true);
  });
});

describe('SessionClient, reopening before the maximum age', () => {
  /** Opens a session, moves the monotonic clock on by `elapsed` ms, and sends once more. */
  async function after(elapsed: number, options: Setup) {
    const context = setup(options);
    await context.client.send(request('/first'));
    context.clock.advance(elapsed);
    await context.client.send(request('/next'));
    return context;
  }
  const REUSED = [...OPENING, 'request', 'request'];
  const REOPENED = [...OPENING, 'request', 'close', ...OPENING, 'request'];

  it.each([
    ['the default 30 s margin, just inside it', 3600, undefined, 3_570_000, REUSED],
    ['the default 30 s margin, just past it', 3600, undefined, 3_570_001, REOPENED],
    ['a 60 s margin, just inside it', 3600, 60, 3_540_000, REUSED],
    ['a 60 s margin, just past it', 3600, 60, 3_540_001, REOPENED],
    ['a tenth of a 100 s age, just inside it', 100, undefined, 90_000, REUSED],
    ['a tenth of a 100 s age, just past it', 100, undefined, 90_001, REOPENED],
    ['a 300 s age under a 300 s margin, just inside a tenth', 300, 300, 270_000, REUSED],
    ['a 300 s age under a 300 s margin, just past a tenth', 300, 300, 270_001, REOPENED],
    ['an age of 1 s, just past a tenth', 1, 5, 901, REOPENED],
  ] as const)('%s', async (_, maxAge, margin, elapsed, calls) => {
    const { coordinator, ended, counts } = await after(elapsed, {
      maxAgeSeconds: maxAge,
      ...(margin === undefined ? {} : { reopenMarginSeconds: margin }),
    });
    expect(coordinator.calls).toEqual(calls);
    expect(ended.map((session) => session.reason)).toEqual(calls === REOPENED ? ['expiring'] : []);
    expect(coordinator.requests).toEqual(['/first', '/next']);
    expectReleased(counts, 1);
  });

  it('never reopens early on an accept that states no maximum age', async () => {
    const { coordinator, ended } = await after(10 * 86_400_000, {});
    expect(coordinator.calls).toEqual(REUSED);
    expect(ended).toEqual([]);
  });

  it('counts device sleep: the monotonic clock jumps while the wall clock stands still', async () => {
    const { client, coordinator, clock, ended } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.elapsed += 3_600_000;
    await client.send(request('/next'));
    expect(coordinator.calls).toEqual(REOPENED);
    expect(ended.map((session) => session.reason)).toEqual(['expiring']);
  });

  it('times the age on the monotonic clock alone, whatever the wall clock does', async () => {
    const { client, coordinator, clock } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.milliseconds += 7_200_000;
    await client.send(request('/next'));
    clock.milliseconds -= 14_400_000;
    await client.send(request('/last'));
    expect(coordinator.calls).toEqual([...REUSED, 'request']);
  });

  it('reopens on a monotonic reading that is no number', async () => {
    const { client, coordinator, clock } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.elapsed = Number.NaN;
    await client.send(request('/next')).catch(() => undefined);
    expect(coordinator.calls.slice(0, 5)).toEqual([...OPENING, 'request', 'close']);
  });

  it('closes an expiring session before it checks the roster', async () => {
    const { client, coordinator, roster, clock, ended } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.advance(3_600_000);
    roster.stale = true;
    roster.current = false;
    expect((await failureOf(client.send(request('/next')))).reason).toBe('client_roster_stale');
    expect(ended.map((session) => session.reason)).toEqual(['expiring']);
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close']);
  });

  it.each([4, 301, 30.5, Number.NaN])('refuses a reopen margin of %s', (margin) => {
    expect(() => setup({ reopenMarginSeconds: margin })).toThrow(RangeError);
  });

  it('takes a reopen margin of 5 and of 300', () => {
    expect(() => setup({ reopenMarginSeconds: 5 })).not.toThrow();
    expect(() => setup({ reopenMarginSeconds: 300 })).not.toThrow();
  });
});

describe('SessionClient.resumed', () => {
  it('closes an expiring session and opens the next, sending no request', async () => {
    const { client, coordinator, clock, ended, opened } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.advance(3_590_000);
    await client.resumed();
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close', ...OPENING]);
    expect(ended.map((session) => session.reason)).toEqual(['expiring']);
    expect(opened).toHaveLength(2);
    await client.send(request('/next'));
    expect(coordinator.calls.slice(-1)).toEqual(['request']);
    expect(coordinator.requests).toEqual(['/first', '/next']);
  });

  it('does nothing for a session with its margin still left, or none open', async () => {
    const fresh = setup({ maxAgeSeconds: 3600 });
    await fresh.client.resumed();
    expect(fresh.coordinator.calls).toEqual([]);
    await fresh.client.send(request('/first'));
    fresh.clock.advance(3_570_000);
    await fresh.client.resumed();
    expect(fresh.coordinator.calls).toEqual([...OPENING, 'request']);
    const ageless = setup({});
    await ageless.client.send(request('/first'));
    ageless.clock.advance(86_400_000);
    await ageless.client.resumed();
    expect(ageless.coordinator.calls).toEqual([...OPENING, 'request']);
  });

  it('never cuts a request in flight', async () => {
    const { client, coordinator, clock } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    let answer = () => {};
    coordinator.fault('request', {
      kind: 'delay',
      until: new Promise<void>((resolve) => {
        answer = resolve;
      }),
    });
    const sending = client.send(request('/waiting'));
    while (coordinator.calls.length < 5) await tick();
    clock.advance(3_600_000);
    await client.resumed();
    answer();
    expect(text(await sending)).toBe('/waiting');
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'request']);
  });

  it('does nothing once the client has closed', async () => {
    const { client, coordinator, clock } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    await client.close();
    clock.advance(3_600_000);
    await client.resumed();
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close']);
  });

  it('rejects when it closed the session and could not open the next', async () => {
    const { client, coordinator, clock, counts } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.advance(3_600_000);
    coordinator.fault('hello', { kind: 'unsent' });
    expect((await failureOf(client.resumed())).reason).toBe('coordinator_unreachable');
    expect(coordinator.calls).toEqual([...OPENING, 'request', 'close', 'responder']);
    expectReleased(counts);
  });
});

describe('SessionClient.send, a resend of the same bytes', () => {
  const answers: Record<string, SessionResponse> = {
    '/replayed': {
      status: 409,
      contentType: 'application/json',
      body: Uint8Array.from('{"reason":"replayed","detail":1.5}', (c) => c.charCodeAt(0)),
    },
    '/roster-changed': {
      status: 409,
      contentType: 'application/json',
      body: Uint8Array.from('{"reason":"roster_changed"}', (c) => c.charCodeAt(0)),
    },
    '/not-json': { status: 500, contentType: 'text/plain', body: Uint8Array.of(0x6f, 0x6b) },
    '/forged': {
      status: 503,
      contentType: 'application/json',
      body: Uint8Array.from('{"reason":"Forged\\nline"}', (c) => c.charCodeAt(0)),
    },
  };
  const handle = (request: SessionRequest): SessionResponse =>
    answers[request.path] ?? { status: 201, contentType: null, body: new Uint8Array(0) };

  it('reads a refusal of the repeat as outcome_unknown, carrying the refusal', async () => {
    const { client } = setup({ handle });
    const failure = await failureOf(client.send(request('/replayed'), { resend: true }));
    expect(failure.reason).toBe('outcome_unknown');
    expect(failure.detail).toMatchObject({ kind: 'outcome_unknown', retry: null });
    if (failure.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
    expect(failure.detail.failure.detail).toEqual({
      kind: 'refused',
      problem: { status: 409, reason: 'replayed' },
    });
  });

  it('passes 409 roster_changed through, as the response it is', async () => {
    const { client } = setup({ handle });
    const response = await client.send(request('/roster-changed'), { resend: true });
    expect(response).toEqual(answers['/roster-changed']);
  });

  it('passes a 2xx answer through', async () => {
    const { client } = setup({ handle });
    expect((await client.send(request('/created'), { resend: true })).status).toBe(201);
  });

  it('checks the reason of a refused repeat, unrecognized_reason when there is none', async () => {
    const { client } = setup({ handle });
    for (const [path, status] of [
      ['/not-json', 500],
      ['/forged', 503],
    ] as const) {
      const failure = await failureOf(client.send(request(path), { resend: true }));
      if (failure.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
      expect(failure.detail.failure.detail).toEqual({
        kind: 'refused',
        problem: { status, reason: 'unrecognized_reason' },
      });
    }
  });

  it('answers any status as it is to a first send', async () => {
    const { client } = setup({ handle });
    expect((await client.send(request('/replayed'))).status).toBe(409);
    expect((await client.send(request('/replayed'), { resend: false })).status).toBe(409);
  });

  it('reads every failure of a repeat as outcome_unknown, never to be sent a third time', async () => {
    const { client, coordinator } = setup({ handle });
    coordinator.fault('responder', { kind: 'unsent' });
    const unsent = await failureOf(client.send(request('/created'), { resend: true }));
    expect(unsent.detail).toMatchObject({ kind: 'outcome_unknown', retry: null });
    if (unsent.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
    expect(unsent.detail.failure.reason).toBe('coordinator_unreachable');
    await client.send(request('/created'));
    coordinator.fault('request', { kind: 'refuse', status: 401, reason: 'session_unknown' });
    const unknown = await failureOf(client.send(request('/created'), { resend: true }));
    expect(unknown.detail).toMatchObject({ kind: 'outcome_unknown', retry: null });
    if (unknown.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
    expect(unknown.detail.failure.reason).toBe('session_unknown');
  });

  it('refuses a resend once the client has closed, as client_closed', async () => {
    const { client } = setup({ handle });
    await client.close();
    expect((await failureOf(client.send(request('/x'), { resend: true }))).reason).toBe(
      'client_closed',
    );
  });
});

describe('SessionClient, what the coordinator says is never shown as it is', () => {
  it.each([
    ['a line break', 'coordinator\n[INFO] forged', 'coordinator\\u000a[INFO] forged'],
    ['an escape and a backslash', 'a\u001b[2J\\b c', 'a\\u001b[2J\\u005cb c'],
    ['non-ASCII', 'coordinatør', 'coordinat\\u00f8r'],
    ['more than 64 code units', `x ${'y'.repeat(70)}`, `x ${'y'.repeat(62)}...`],
  ])('escapes a hinted responder with %s', async (_, hint, shown) => {
    const { client, coordinator } = setup();
    coordinator.hint = hint;
    const failure = await failureOf(client.send(request('/')));
    expect(failure.detail).toEqual({ kind: 'responder_not_routing', responder: shown });
    expect(failure.message).toBe('session client: responder_not_routing');
  });

  it('shows a token as it is', async () => {
    const { client, coordinator } = setup();
    coordinator.hint = 'mac-1';
    expect((await failureOf(client.send(request('/')))).detail).toEqual({
      kind: 'responder_not_routing',
      responder: 'mac-1',
    });
  });
});

describe('SessionClient, failures from outside the protocol', () => {
  it('wraps an error the roster port throws as internal_error, keeping it as the cause', async () => {
    const { client, coordinator, roster } = setup();
    const broken = new TypeError('roster store failed');
    roster.fresh = async () => {
      throw broken;
    };
    const failure = await failureOf(client.send(request('/')));
    expect(failure.reason).toBe('internal_error');
    expect(failure.cause).toBe(broken);
    expect(coordinator.calls).toEqual([]);
  });

  it('wraps a provider fault in the accept, releasing Ki', async () => {
    const fault = new Error('library fault');
    const crypto: VectorProvider = {
      ...vectorProvider,
      checkEncapsulationKey: async () => {
        throw fault;
      },
    };
    const { client, counts } = setup({ crypto });
    const failure = await failureOf(client.send(request('/')));
    expect(failure.reason).toBe('internal_error');
    expect(failure.cause).toBe(fault);
    expectReleased(counts);
  });

  it('keeps the original failure when Ki fails to release', async () => {
    const crypto: VectorProvider = {
      ...vectorProvider,
      releaseDecapsulationKey: async () => {
        throw new Error('release fault');
      },
    };
    const { client, coordinator } = setup({ crypto });
    coordinator.fault('hello', { kind: 'refuse', status: 403, reason: 'not_authorized' });
    expect((await failureOf(client.send(request('/')))).reason).toBe('not_authorized');
    coordinator.fault('hello', { kind: 'unsent' });
    expect((await failureOf(client.send(request('/')))).reason).toBe('coordinator_unreachable');
    const newer = { ...fleet.document, version: 2 };
    coordinator.adopt(snapshotOf(newer));
    expect((await failureOf(client.send(request('/')))).reason).toBe('roster_stale');
  });

  it('wraps an error in resumed() as internal_error', async () => {
    const { client, roster, clock } = setup({ maxAgeSeconds: 3600 });
    await client.send(request('/first'));
    clock.advance(3_600_000);
    const broken = new RangeError('roster store failed');
    roster.fresh = async () => {
      throw broken;
    };
    const failure = await failureOf(client.resumed());
    expect(failure.reason).toBe('internal_error');
    expect(failure.cause).toBe(broken);
  });

  it('wraps an internal error of a resend as outcome_unknown', async () => {
    const { client, roster } = setup();
    roster.fresh = async () => {
      throw new TypeError('roster store failed');
    };
    const failure = await failureOf(client.send(request('/'), { resend: true }));
    if (failure.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
    expect(failure.detail.failure.reason).toBe('internal_error');
  });
});

describe('SessionClient, a coordinator that restarted', () => {
  it('reads its 401 session_unknown as outcome_unknown, the same bytes allowed again', async () => {
    const { client, coordinator, ended } = setup();
    await client.send(request('/before'));
    coordinator.restart();
    const failure = await failureOf(client.send(request('/once')));
    expect(failure.detail).toMatchObject({ kind: 'outcome_unknown', retry: 'same-bytes' });
    if (failure.detail.kind !== 'outcome_unknown') throw new Error('not outcome_unknown');
    expect(failure.detail.failure.detail).toEqual({
      kind: 'refused',
      problem: { status: 401, reason: 'session_unknown' },
    });
    expect(ended.map((session) => session.reason)).toEqual(['session_unknown']);
    expect(coordinator.requests).toEqual(['/before']);
  });
});
