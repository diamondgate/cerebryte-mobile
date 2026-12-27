# @cerebryte-mobile/crypto-native

The app's `CryptoProvider` (see `packages/core/src/crypto/provider.ts`), as an Expo module for iOS and Android over the platform's own cryptography: CryptoKit and the Security framework on iOS, the Java platform providers on Android. No cryptography is first-party.

It exports:

- `nativeCryptoProvider`. On both platforms it implements `sha256`, `sha512` and `randomBytes` natively. `randomBytes` takes the contract's whole lengths from 0 to 1 MiB, and asks the native module for at most 65536 bytes a call, the limit WebCrypto's `getRandomValues` sets. On iOS it also implements, on CryptoKit, `checkPublicKey` and `verify` (RFC 10073 MLDSA65-ECDSA-P256-SHA512), `checkEncapsulationKey`, `generateDecapsulationKey` and `releaseDecapsulationKey` (X-Wing), `setupSender` and `setupRecipient` (HPKE base mode, X-Wing, HKDF-SHA256 and AES-256-GCM), and `aesGcmSeal` and `aesGcmOpen`. A method the platform does not implement yet fails closed: `checkPublicKey`, `verify` and `checkEncapsulationKey`, which the contract says never reject, resolve false, and the rest reject with an `UnsupportedError` whose `code` is `unsupported`. That is every method but the hashes and random bytes on Android, and signing (`generateSigningKey`, `signingPublicKey`, `sign`) on both.
- `elapsedMilliseconds`, the session client's monotonic clock (`SessionClientClock['elapsedMilliseconds']`). It counts from any origin, in fractional milliseconds, and keeps counting while the device sleeps: `CLOCK_MONOTONIC_RAW` on iOS, `SystemClock.elapsedRealtimeNanos` on Android.

Bytes cross the bridge as copies: a `Uint8Array` arrives natively as `Data` (iOS) or `ByteArray` (Android), and those return to JavaScript as a new `Uint8Array`. The adapter checks every argument against the contract's bounds before the native call, and checks each answer's type and length after it. The native side checks again: it takes the random length as a JavaScript number and refuses NaN, infinities, fractions and anything outside 0 to 65536, so a bad length cannot trap, truncate or exhaust memory, and the CryptoKit code checks every length the contract sets.

X-Wing keys and HPKE contexts stay native. Each is an Expo shared object with no JavaScript constructor, so only the native module mints one, and JavaScript holds only the handle. The provider keeps the native key behind each X-Wing handle it mints, so it refuses a handle it did not mint, whether made through the handle's constructor or by another provider. The adapter runs each handle's calls one at a time, in the order they are made, and the native object holds its key or context behind a lock as a backstop. Releasing a handle waits for the calls made before it, has the native module drop the key or context, then calls Expo's `release()`; every later call rejects, and releasing again resolves. CryptoKit gives no way to zero its key memory, so release erases what the platform allows: CryptoKit frees the key once nothing refers to it. A recipient context's `open` resolves null, leaving the context as it was, for a ciphertext that does not open: the CryptoKit code opens a copy of its HPKE recipient and keeps it only once the ciphertext opens. A seal or an open whose native answer has the wrong length is a native fault: the native context has already moved on, so the adapter releases it before any later call runs, and each later call rejects as released.

**Do not wire `nativeCryptoProvider` into any app path until `verify` is native on every platform the app ships on, and signing is native.** On Android, `verify`, `checkPublicKey` and `checkEncapsulationKey` still resolve false for every input, so every signature and key would be refused.

## Needs a development build

The module is native code, so Expo Go cannot load it: importing the package there throws. Run the app as a development build, made with `npx expo prebuild` or `npx expo run:ios` / `npx expo run:android` from `apps/mobile`.

## Platform minimums

- **iOS 26.0**, in the podspec and in the app's `expo-build-properties`. CryptoKit's ML-DSA, X-Wing and HPKE suites need it.
- **Android 12 (API 31)**, the app's minSdk, set in its `expo-build-properties`. The module declares none of its own: Expo's Gradle plugin gives it the app's.

## Layout

| Path                                                                          | What it holds                                                           |
| ----------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `src/provider.ts`                                                             | The adapter over a typed native interface. It imports no Expo code      |
| `src/index.ts`                                                                | Loads the native module and exports the provider and the clock          |
| `ios/Sources/CerebryteCryptoCore/`                                            | The iOS code itself, on CryptoKit, Security and Darwin. No Expo imports |
| `ios/CerebryteCryptoModule.swift`                                             | The thin Expo adapter on iOS                                            |
| `ios/Package.swift`, `ios/Tests/`                                             | The iOS code alone as a SwiftPM package, and its tests                  |
| `android/src/main/java/expo/modules/cerebrytecrypto/crypto/`                  | The Android code itself. No Expo imports                                |
| `android/src/main/java/expo/modules/cerebrytecrypto/CerebryteCryptoModule.kt` | The thin Expo adapter on Android                                        |

## Checks

From the repository root, `npm test` runs the adapter's tests against a fake native module, and `npm run typecheck` type-checks the package.

The CryptoKit code has its own tests, run with `xcodebuild test` on an iOS Simulator. They replay the provider transcript: every call the core's tests make with fixed inputs on the test providers, with what each gave, which CryptoKit must answer alike. `npm run vectors:native` writes it to `ios/Tests/provider-transcript.json`, which git ignores; the tests fail without it. They also check the engine's vectors in `spec/engine` directly, and read both through `#filePath`, which the simulator can read.

The `native` GitHub Actions workflow runs those tests and builds the app with the module for both platforms. It only checks: it holds no secrets and never signs or uploads. To run the same locally:

```sh
# iOS: Xcode 26 or later, an iOS 26 or later simulator, and CocoaPods
npm run vectors:native
(cd packages/crypto-native/ios && xcodebuild test -scheme CerebryteCryptoCore \
  -destination "id=$(../../../.github/scripts/ios-simulator.sh)" CODE_SIGNING_ALLOWED=NO)
cd apps/mobile
npx expo prebuild -p ios --no-install
(cd ios && pod install)
(cd ios && xcodebuild build -workspace Cerebryte.xcworkspace -scheme Cerebryte \
  -configuration Debug -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath build ARCHS=arm64 CODE_SIGNING_ALLOWED=NO)

# Android: JDK 17 and the Android SDK, with ANDROID_HOME set
cd apps/mobile
npx expo prebuild -p android --no-install
(cd android && ./gradlew assembleDebug -PreactNativeArchitectures=x86_64)
```

Prebuild writes `apps/mobile/ios` and `apps/mobile/android`, which git ignores.
