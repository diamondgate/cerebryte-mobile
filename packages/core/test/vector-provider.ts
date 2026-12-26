// The test-only VectorCryptoProvider: the Node provider's composite signatures, hashes and random
// bytes, with X-Wing, HPKE and AES-256-GCM from ./hpke. Never exported from the package and never
// imported by production code; the app's provider is native.
import type { VectorCryptoProvider } from '../src/crypto/provider';
import {
  aesGcmOpen,
  aesGcmSeal,
  checkEncapsulationKey,
  decapsulate,
  generateKeyPair,
  setupRecipient,
  setupSender,
  XWingKey,
} from './hpke';
import { type NodeSigningKey, nodeProvider } from './node-provider';

export type VectorProvider = VectorCryptoProvider<NodeSigningKey, XWingKey>;

export const vectorProvider: VectorProvider = {
  ...nodeProvider,
  generateDecapsulationKey: async () => generateKeyPair(),
  decapsulationKeyFromSeed: async (seed) => XWingKey.fromSeed(seed),
  decapsulate: async (key, encapsulation) => decapsulate(key, encapsulation),
  releaseDecapsulationKey: async (key) => XWingKey.release(key),
  checkEncapsulationKey,
  setupSender,
  setupRecipient,
  aesGcmSeal,
  aesGcmOpen,
};
