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
