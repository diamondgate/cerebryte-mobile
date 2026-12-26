// What the session handshake and the session client need of the initiator's roster
// (docs/spec/session.md, "The initiator's roster"): interfaces only. The roster itself, taken only
// from rosters and checkpoints the app verifies, and kept current through the signed directory,
// lives behind them.
import type { SignerDirectory } from '../protocol/signed-object-verifier';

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
   * Whether `id` holds node.route at `nowSeconds`: an active, unexpired node with a live binding to
   * a role that grants it with no condition.
   */
  holdsNodeRoute(id: string, nowSeconds: bigint): boolean;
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
