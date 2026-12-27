// What the session handshake and the session client need of the initiator's roster
// (docs/spec/session.md, "The initiator's roster"): interfaces only. The roster itself, taken only
// from rosters and checkpoints the app verifies, and kept current through the signed directory,
// lives behind them.
import type { SignerDirectory } from '../protocol/signed-object-verifier';

/**
 * A permission the initiator requires of a responder: node.route of the coordinator, or
 * node.model.serve of a model gateway (session.md, "Routed sessions").
 */
export type ResponderPermission = 'node.route' | 'node.model.serve';

/** One roster as the initiator holds it: what the accept is checked under. */
export interface SessionRosterSnapshot {
  /**
   * The roster's identities, at its version. It must not resolve the development key: no session
   * is signed by it, and the initiator refuses a directory that does.
   */
  readonly signers: SignerDirectory;
  /** 16 UUID bytes in RFC 9562 order. */
  readonly fleetId: Uint8Array;
  /** The roster's suite floor. */
  readonly minimumSuite: number;
  readonly epoch: bigint;
  /** Raised only from vault-signed rosters; the roster's own epoch is a floor under it. */
  readonly highestEpochSeen: bigint;
  /**
   * Whether `id` holds `permission` at `nowSeconds`: an active, unexpired node with a live binding
   * to a role that grants it with no condition. A verified roster grants either permission only to
   * nodes and only with no condition.
   */
  holds(permission: ResponderPermission, id: string, nowSeconds: bigint): boolean;
  /**
   * An opaque key of `id`'s roster entry, equal for two snapshots exactly when the entries, relay
   * mark included, are equal; undefined when the roster lists no such identity.
   */
  entryKey(id: string): string | undefined;
}

/**
 * The roster the session client checks the coordinator against, kept current through the signed
 * directory. It is fresh while a checkpoint for the roster held is within the bound the client
 * holds itself to, and no session opens past it. Its methods reject with a ClientFailure.
 *
 * fresh() and refresh() run inside the client's turn, so a port must never call back into the
 * same SessionClient, for its directory read or anything else: that call would wait for the turn
 * the port's own caller holds, and neither would ever finish. Over the direct HTTP carrier the
 * directory is read outside any session. A relay carrier, where the directory may only be reached
 * through the session, will need a directory path the client runs within the turn it holds.
 */
export interface SessionRoster {
  /** Whether a checkpoint for the roster held is within the bound at `nowSeconds`. */
  isFresh(nowSeconds: bigint): boolean;
  /**
   * The roster held, once fresh: as it is when it is, or after asking the directory for newer
   * rosters and a newer checkpoint. Rejects with client_roster_stale when still past the bound.
   */
  fresh(): Promise<SessionRosterSnapshot>;
  /**
   * Asks the directory for the rosters after the newest held, adopts every roster and checkpoint
   * delivered that verifies, and answers the roster held then. Rejects with client_roster_stale
   * when none is held even then.
   */
  refresh(): Promise<SessionRosterSnapshot>;
}
