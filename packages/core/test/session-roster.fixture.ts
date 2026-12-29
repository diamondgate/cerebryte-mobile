// Rosters for the session tests, test-only: a simplified SessionRosterSnapshot over a roster
// document, and the session vectors' two rosters, parsed and read but not verified. The vectors pin
// them by hash, and the second must chain to the first. The real roster model (verification, the
// chain, checkpoints and the full grant evaluation) lives behind the roster port.
import vector from '../../../spec/engine/session.json' with { type: 'json' };
import { toBase64 } from '../src/bytes';
import { contentHash, parseSignedObject } from '../src/protocol/signed-object';
import { SignerDirectory } from '../src/protocol/signed-object-verifier';
import { ClientFailure } from '../src/session/client';
import type { SessionRoster, SessionRosterSnapshot } from '../src/session/roster-port';
import { nodeProvider } from './node-provider';
import { type CompositeKey, bytes, compositeKey, uuid } from './signed-object.fixtures';

export interface RosterKey {
  public_key: string;
}
export interface RosterBinding {
  role: string;
  expires?: number;
}
export interface RosterIdentity {
  id: string;
  kind: string;
  status: string;
  expires?: number;
  bindings: RosterBinding[];
  identity_key?: RosterKey;
  presence_key?: RosterKey;
  relay?: string[];
  [field: string]: unknown;
}
export interface RosterRole {
  name: string;
  grants: { permission: string; condition: string }[];
}
export interface RosterDocument {
  version: number;
  epoch: number;
  fleet_id: string;
  minimum_suite: number;
  identities: RosterIdentity[];
  roles: RosterRole[];
  previous_hash?: string;
  [field: string]: unknown;
}

/** JSON with its object members sorted, so equal entries give equal text. */
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const members = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${members.map(([name, member]) => `${JSON.stringify(name)}:${canonical(member)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

const live = (expires: number | undefined, now: bigint) =>
  expires === undefined || now <= BigInt(expires);

/**
 * A snapshot of `document`: node.route and node.model.serve as session.md states them, with no
 * condition and no scope.
 */
export function snapshotOf(
  document: RosterDocument,
  options: { highestEpochSeen?: bigint; acceptedUnderDevelopmentKey?: boolean } = {},
): SessionRosterSnapshot {
  const identities = new Map(document.identities.map((identity) => [identity.id, identity]));
  const granting = (permission: string) =>
    new Set(
      document.roles
        .filter((role) =>
          role.grants.some(
            (grant) => grant.permission === permission && grant.condition === 'none',
          ),
        )
        .map((role) => role.name),
    );
  const signers = new SignerDirectory({
    rosterVersion: BigInt(document.version),
    acceptedUnderDevelopmentKey: options.acceptedUnderDevelopmentKey ?? false,
    signers: document.identities.map((identity) => [
      identity.id,
      {
        active: identity.status === 'active',
        ...(identity.expires !== undefined && { expiresAt: BigInt(identity.expires) }),
        ...(identity.identity_key && {
          identityPublicKey: bytes(identity.identity_key.public_key),
        }),
        ...(identity.presence_key && {
          presencePublicKey: bytes(identity.presence_key.public_key),
        }),
      },
    ]),
  });
  return {
    signers,
    fleetId: uuid(document.fleet_id),
    minimumSuite: document.minimum_suite,
    epoch: BigInt(document.epoch),
    highestEpochSeen: options.highestEpochSeen ?? BigInt(document.epoch),
    holds(permission, id, now) {
      const identity = identities.get(id);
      const roles = granting(permission);
      return (
        identity !== undefined &&
        identity.kind === 'node' &&
        identity.status === 'active' &&
        live(identity.expires, now) &&
        identity.bindings.some((binding) => roles.has(binding.role) && live(binding.expires, now))
      );
    },
    entryKey(id) {
      const identity = identities.get(id);
      return identity && canonical(identity);
    },
  };
}

/** A body of ASCII JSON, as the vectors' rosters are. */
function documentOf(body: Uint8Array): RosterDocument {
  if (body.some((byte) => byte >= 0x80)) throw new Error('a roster body is not ASCII');
  return JSON.parse(
    Array.from(body, (byte) => String.fromCharCode(byte)).join(''),
  ) as RosterDocument;
}

/**
 * The session vectors' rosters, in order, then `extra` if given, as a case's roster is accepted
 * after the file's; each read from its signed object; the last, both parties' roster, as a
 * snapshot accepted under development trust. Throws unless each chains to the one before it by its
 * content hash.
 */
export async function vectorRoster(extra?: string): Promise<{
  names: string[];
  documents: RosterDocument[];
  snapshot: SessionRosterSnapshot;
}> {
  const objects: Record<string, string> = vector.objects;
  const names = extra === undefined ? vector.rosters : [...vector.rosters, extra];
  const parsed = names.map((name) => parseSignedObject(bytes(objects[name] ?? '')));
  const documents = parsed.map((object) => documentOf(object.body));
  for (let index = 1; index < parsed.length; index++) {
    const previous = parsed[index - 1];
    if (!previous) throw new Error('no previous roster');
    const hash = toBase64(await contentHash(nodeProvider, previous));
    if (documents[index]?.previous_hash !== hash) throw new Error('the rosters do not chain');
  }
  const head = documents.at(-1);
  if (!head) throw new Error('no roster');
  return { names, documents, snapshot: snapshotOf(head, { acceptedUnderDevelopmentKey: true }) };
}

/** The fleet of the throwaway rosters: the vectors' own. */
export const FLEET_ID = '6F1D3C1E-9A4B-4C55-8E2A-3B7D9F0A1C24';

export interface ThrowawayRoster {
  document: RosterDocument;
  /** Each identity's throwaway identity key, by id. */
  keys: Map<string, CompositeKey>;
}

/**
 * A roster of throwaway keys: `phone`, a client device; `coordinator-1`, a node holding node.route;
 * `mac-1`, a node holding neither node.route nor node.model.serve; and `gateway-1`, a model
 * gateway, a node holding node.model.serve alone. Keys are generated per run and never leave it.
 */
export async function throwawayRoster(): Promise<ThrowawayRoster> {
  const keys = new Map<string, CompositeKey>();
  const identity = async (id: string, kind: string, roles: string[]): Promise<RosterIdentity> => {
    const key = await compositeKey();
    keys.set(id, key);
    return {
      id,
      kind,
      status: 'active',
      bindings: roles.map((role) => ({ role })),
      identity_key: { public_key: toBase64(key.publicKey) },
    };
  };
  return {
    keys,
    document: {
      version: 1,
      epoch: 1,
      fleet_id: FLEET_ID,
      minimum_suite: 1,
      roles: [
        { name: 'coordinator', grants: [{ permission: 'node.route', condition: 'none' }] },
        { name: 'worker', grants: [{ permission: 'node.heartbeat', condition: 'none' }] },
        { name: 'client', grants: [{ permission: 'jobs.submit', condition: 'none' }] },
        {
          name: 'model-gateway',
          grants: [{ permission: 'node.model.serve', condition: 'none' }],
        },
      ],
      identities: [
        await identity('phone', 'client-device', ['client']),
        await identity('coordinator-1', 'node', ['coordinator']),
        await identity('mac-1', 'node', ['worker']),
        await identity('gateway-1', 'node', ['model-gateway']),
      ],
    },
  };
}

/**
 * A SessionRoster over snapshots: fresh unless `stale`; refresh() adopts the next of `updates`,
 * if any, and ends `stale` when the directory is `current`.
 */
export class FakeSessionRoster implements SessionRoster {
  held: SessionRosterSnapshot;
  /** The rosters refresh() adopts, one each time. */
  readonly updates: SessionRosterSnapshot[] = [];
  /** No checkpoint for the roster held is within the bound. */
  stale = false;
  /** The directory has a checkpoint within the bound for refresh() to adopt. */
  current = true;
  refreshes = 0;

  constructor(held: SessionRosterSnapshot) {
    this.held = held;
  }

  isFresh(): boolean {
    return !this.stale;
  }

  async fresh(): Promise<SessionRosterSnapshot> {
    if (!this.stale) return this.held;
    await this.refresh();
    if (this.stale) throw new ClientFailure({ kind: 'client_roster_stale' });
    return this.held;
  }

  async refresh(): Promise<SessionRosterSnapshot> {
    this.refreshes++;
    this.held = this.updates.shift() ?? this.held;
    if (this.current) this.stale = false;
    return this.held;
  }
}
