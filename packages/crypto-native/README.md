# @cerebryte-mobile/crypto-native

The app's `CryptoProvider` (see `packages/core/src/crypto/provider.ts`), as an Expo module for iOS and Android over the platform's own cryptography: CryptoKit and the Security framework on iOS, the Java platform providers on Android. No cryptography is first-party.

It exports:

- `nativeCryptoProvider`. On both platforms it implements `sha256`, `sha512` and `randomBytes` natively. `randomBytes` takes the contract's whole lengths from 0 to 1 MiB, and asks the native module for at most 65536 bytes a call, the limit WebCrypto's `getRandomValues` sets. On iOS it also implements, on CryptoKit, `generateSigningKey`, `signingPublicKey` and `sign` (see [Signing keys](#signing-keys)), `checkPublicKey` and `verify` (RFC 10073 MLDSA65-ECDSA-P256-SHA512), `checkEncapsulationKey`, `generateDecapsulationKey` and `releaseDecapsulationKey` (X-Wing), `setupSender` and `setupRecipient` (HPKE base mode, X-Wing, HKDF-SHA256 and AES-256-GCM), and `aesGcmSeal` and `aesGcmOpen`. A method the platform does not implement yet fails closed: `checkPublicKey`, `verify` and `checkEncapsulationKey`, which the contract says never reject, resolve false, and the rest reject with an `UnsupportedError` whose `code` is `unsupported`. That is every method but the hashes and random bytes on Android.
- The module's own signing key calls, which the core does not make: `loadSigningKey(id)`, `deleteSigningKey(id)`, `releaseSigningKey(key)`, `signingKeyId(key)` and `signingKeyProtection(key)`. On Android they reject as unsupported.
- `elapsedMilliseconds`, the session client's monotonic clock (`SessionClientClock['elapsedMilliseconds']`). It counts from any origin, in fractional milliseconds, and keeps counting while the device sleeps: `CLOCK_MONOTONIC_RAW` on iOS, `SystemClock.elapsedRealtimeNanos` on Android.

Bytes cross the bridge as copies: a `Uint8Array` arrives natively as `Data` (iOS) or `ByteArray` (Android), and those return to JavaScript as a new `Uint8Array`. The adapter checks every argument against the contract's bounds before the native call, and checks each answer's type and length after it. The native side checks again: it takes the random length as a JavaScript number and refuses NaN, infinities, fractions and anything outside 0 to 65536, so a bad length cannot trap, truncate or exhaust memory, and the CryptoKit code checks every length the contract sets.

X-Wing keys and HPKE contexts stay native. Each is an Expo shared object with no JavaScript constructor, so only the native module mints one, and JavaScript holds only the handle. The provider keeps the native key behind each X-Wing handle it mints, so it refuses a handle it did not mint, whether made through the handle's constructor or by another provider. The adapter runs each handle's calls one at a time, in the order they are made, and the native object holds its key or context behind a lock as a backstop. Releasing a handle waits for the calls made before it, has the native module drop the key or context, then calls Expo's `release()`; every later call rejects, and releasing again resolves. CryptoKit gives no way to zero its key memory, so release erases what the platform allows: CryptoKit frees the key once nothing refers to it. A recipient context's `open` resolves null, leaving the context as it was, for a ciphertext that does not open: the CryptoKit code opens a copy of its HPKE recipient and keeps it only once the ciphertext opens. A seal or an open whose native answer has the wrong length is a native fault: the native context has already moved on, so the adapter releases it before any later call runs, and each later call rejects as released.

**Do not wire `nativeCryptoProvider` into any app path until Android is native too.** On Android, `verify`, `checkPublicKey` and `checkEncapsulationKey` still resolve false for every input, so every signature and key would be refused, and signing rejects as unsupported.

## Signing keys

A signing key is an RFC 10073 MLDSA65-ECDSA-P256-SHA512 composite, signed as the engine signs: ML-DSA-65 over M' with the scheme's label as its context, and ECDSA P-256 with SHA-256 over M'. The signature is the 3309-byte ML-DSA-65 signature followed by the DER ECDSA signature. `sign` takes a context of at most 255 bytes. Signing is hedged: two signatures of one message differ in both halves.

- **On a device**, both halves are made in the Secure Enclave, with CryptoKit's default access control: the key signs once the device has been unlocked after it starts, with no presence check, and never on another device. The private halves never leave the Secure Enclave. If it cannot make either half, `generateSigningKey` rejects with an error that says so. No software key is made in its place: a device build has no software signer at all, which the `native` workflow checks by building for a device and looking for it.
- **On the simulator**, both halves are software CryptoKit keys in memory, so the provider can be tested end to end. Only a simulator build has this signer. The simulator's Secure Enclave is an emulation, not secure hardware, so it is never used to sign there.

`signingKeyProtection(key)` reports where each half is held, as `{ mldsa, ecdsa }`, each `'hardware'` or `'software'`: hardware for both on a device, software for both on the simulator.

`generateSigningKey` stores each key in the Keychain under a fresh id of 32 lowercase hex digits, which `signingKeyId` gives. It is one generic-password item per key, readable after first unlock and only on this device, and never synchronized. The item holds the Secure Enclave's key blobs (on the simulator, the software keys), framed as the engine frames its Secure Enclave key file: a tag naming the kind of key and the format's version, each blob with its length, the public key, and a SHA-256 digest of all of it. CryptoKit stops the process on some blobs that are not its own, so `loadSigningKey` checks the tag, every length and the digest before any blob reaches CryptoKit, and the key it gets back must have the recorded public key. It refuses anything else, such as another kind's key, a damaged item or another version, without a crash.

`releaseSigningKey` drops a key from memory and erases what the platform allows. The stored key stays, so it can be loaded again. Release every handle once done with it: the provider holds its handles only weakly, so one the app drops is not leaked, but its key stays in memory until the garbage collector takes it. `deleteSigningKey` removes the stored key. It first releases every live handle to that key the provider minted, waiting for the calls already made on them, so none of them signs again. A load of that key already under way when the delete begins rejects, and releases what it loaded; a load begun during the delete waits for it. If the adapter refuses a key `generateSigningKey` has already stored, it deletes the stored item as a best effort; only a key whose id itself is malformed can leave its item behind, as nothing then names it. Signing key handles are branded as X-Wing handles are: the provider refuses a handle it did not mint, and an X-Wing handle is not a signing key handle, nor the other way round.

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

The CryptoKit code has its own tests, run with `xcodebuild test` on an iOS Simulator. The signing tests sign with the build's own signer and check each signature with the native `verify`, which the transcript holds to the core's verifier. The Secure Enclave signer's tests run wherever `SecureEnclave.isAvailable`: on a device, and on a simulator whose runtime emulates a Secure Enclave. The Keychain tests need a test host with a Keychain entitlement. The SwiftPM test host on a simulator has none, so there, and only there, they skip. `ios/KeychainHost` is an empty app that hosts them on a simulator instead: signed to run locally, with no signing identity and no team, it gets the entitlement, and there a refused Keychain fails them rather than skipping. On a device they run in the package's own tests. The tests also replay the provider transcript: every call the core's tests make with fixed inputs on the test providers, with what each gave, which CryptoKit must answer alike. `npm run vectors:native` writes it to `ios/Tests/provider-transcript.json`, which git ignores; the tests fail without it. They also check the engine's vectors in `spec/engine` directly, and read both through `#filePath`, which the simulator can read.

The `native` GitHub Actions workflow runs those tests, the Keychain tests in the host app, and a check that a device build of the module has no software signer. It notes how many Secure Enclave signer tests ran and how many skipped on its simulator. It bundles the JavaScript for iOS, once for the app and once with this package as the entry, as the app does not import the package yet and Babel can refuse code that TypeScript and Vitest accept. It also builds the app with the module for both platforms. It only checks: it holds no secrets, signs with no identity and uploads nothing. To run the same locally:

```sh
# iOS: Xcode 26 or later, an iOS 26 or later simulator, and CocoaPods
npm run vectors:native
(cd packages/crypto-native/ios && xcodebuild test -scheme CerebryteCryptoCore \
  -destination "id=$(../../../.github/scripts/ios-simulator.sh)" CODE_SIGNING_ALLOWED=NO)
(cd packages/crypto-native/ios/KeychainHost && xcodebuild test -project KeychainHost.xcodeproj \
  -scheme KeychainHost -destination "id=$(../../../../.github/scripts/ios-simulator.sh)" \
  -only-testing:KeychainHostTests/KeychainTests SWIFT_SUPPRESS_WARNINGS=NO)
(cd packages/crypto-native/ios && ../../../.github/scripts/ios-device-signer.sh "$(mktemp -d)")
cd apps/mobile
../../.github/scripts/ios-bundle.sh "$(mktemp -d)"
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

### On a device

CI runs no test on a device, so the Secure Enclave on real hardware, and the Keychain there, are checked by hand. You need Xcode 26 or later, an iPhone on iOS 26 or later with Developer Mode on, connected to the Mac and trusted, and an Apple development team signed in to Xcode. The tests run as a signed debug build. The transcript and vector tests read files on the Mac, which a device cannot reach, so run only the signing tests:

```sh
cd packages/crypto-native/ios
xcrun devicectl list devices   # the iPhone's identifier
xcodebuild test -scheme CerebryteCryptoCore -destination "platform=iOS,id=<device identifier>" \
  -allowProvisioningUpdates DEVELOPMENT_TEAM=<your team ID> \
  -only-testing:CerebryteCryptoCoreTests/SigningKeyTests \
  -only-testing:CerebryteCryptoCoreTests/SecureEnclaveSignersTests \
  -only-testing:CerebryteCryptoCoreTests/KeychainTests
```

In Xcode instead: open `packages/crypto-native/ios/Package.swift`, choose the `CerebryteCryptoCore` scheme and the iPhone, choose the team under the test target's signing settings if Xcode asks, and run those three test classes from the Test navigator. None of their tests should skip. A skip means the run did not reach the Secure Enclave or the Keychain, so it checked nothing.
