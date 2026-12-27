import type { SessionClientClock } from '@cerebryte-mobile/core';
import { requireNativeModule } from 'expo';
import { createNativeCryptoProvider } from './provider';
import type { CryptoNativeModule } from './provider';

export { UnsupportedError } from './provider';
export type {
  DecapsulationKeyHandle,
  KeyProtection,
  NativeCryptoProvider,
  SigningKeyHandle,
  SigningKeyProtection,
} from './provider';

// Throws on import where the module is not linked, as in Expo Go: the app needs a development or
// release build.
const native = requireNativeModule<CryptoNativeModule>('CerebryteCrypto');

/** The platform's CryptoProvider. */
export const nativeCryptoProvider = createNativeCryptoProvider(native);

/**
 * The session client's monotonic clock: milliseconds from any origin that keep counting while the
 * device sleeps (CLOCK_MONOTONIC_RAW on iOS, SystemClock.elapsedRealtimeNanos on Android).
 */
export const elapsedMilliseconds: SessionClientClock['elapsedMilliseconds'] = () =>
  native.elapsedMilliseconds();
