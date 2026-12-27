# @cerebryte-mobile/crypto-native

The app's `CryptoProvider` (see `packages/core/src/crypto/provider.ts`), as an Expo module for iOS and Android over the platform's own cryptography: CryptoKit and the Security framework on iOS, the Java platform providers on Android. No cryptography is first-party.

It exports:

- `nativeCryptoProvider`. Natively it implements `sha256`, `sha512` and `randomBytes`. `randomBytes` takes the contract's whole lengths from 0 to 1 MiB, and asks the native module for at most 65536 bytes a call, the limit WebCrypto's `getRandomValues` sets. Every other method fails closed. `checkPublicKey`, `verify` and `checkEncapsulationKey`, which the contract says never reject, resolve false. The rest reject with an `UnsupportedError` whose `code` is `unsupported`.
- `elapsedMilliseconds`, the session client's monotonic clock (`SessionClientClock['elapsedMilliseconds']`). It counts from any origin, in fractional milliseconds, and keeps counting while the device sleeps: `CLOCK_MONOTONIC_RAW` on iOS, `SystemClock.elapsedRealtimeNanos` on Android.

Bytes cross the bridge as copies: a `Uint8Array` arrives natively as `Data` (iOS) or `ByteArray` (Android), and those return to JavaScript as a new `Uint8Array`. The adapter checks every argument against the contract's bounds before the native call, and checks each answer's type and length after it. The native side checks again: it takes the random length as a JavaScript number and refuses NaN, infinities, fractions and anything outside 0 to 65536, so a bad length cannot trap, truncate or exhaust memory.

**Do not wire `nativeCryptoProvider` into any app path until `verify` is native.** Until then `verify`, `checkPublicKey` and `checkEncapsulationKey` resolve false for every input, so every signature and key would be refused.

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
| `android/src/main/java/expo/modules/cerebrytecrypto/crypto/`                  | The Android code itself. No Expo imports                                |
| `android/src/main/java/expo/modules/cerebrytecrypto/CerebryteCryptoModule.kt` | The thin Expo adapter on Android                                        |

## Checks

From the repository root, `npm test` runs the adapter's tests against a fake native module, and `npm run typecheck` type-checks the package.

The `native` GitHub Actions workflow builds the app with the module for both platforms. It only checks: it holds no secrets and never signs or uploads. To run the same builds locally:

```sh
# iOS: Xcode 26 or later and CocoaPods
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
