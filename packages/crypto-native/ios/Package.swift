// swift-tools-version:6.2
import PackageDescription

// The CryptoKit code alone, without the Expo adapter, so its tests run with `xcodebuild test` on
// an iOS Simulator. The app builds the same sources through the podspec; this package is for the
// tests only.
let strict: [SwiftSetting] = [.treatAllWarnings(as: .error)]

let package = Package(
  name: "CerebryteCryptoCore",
  // CryptoKit's ML-DSA, X-Wing and HPKE suites need iOS 26.
  platforms: [.iOS(.v26)],
  products: [.library(name: "CerebryteCryptoCore", targets: ["CerebryteCryptoCore"])],
  targets: [
    .target(name: "CerebryteCryptoCore", swiftSettings: strict),
    .testTarget(
      name: "CerebryteCryptoCoreTests", dependencies: ["CerebryteCryptoCore"],
      swiftSettings: strict),
  ]
)
