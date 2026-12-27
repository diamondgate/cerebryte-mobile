#!/usr/bin/env bash
# Builds the module's CryptoKit code for an iOS device and fails unless it signs only in the
# Secure Enclave. The software signer, which exists for the simulator, must not be in it at all,
# under its own name or any other: the object may make no use of a software signing key, whether
# CryptoKit's or a Security framework SecKey. Swift symbol names hold the type's name as written,
# so nm finds it, and the record tags are strings.
# Run from packages/crypto-native/ios. Usage: ios-device-signer.sh <derived data directory>
set -euo pipefail

derived=$1
xcodebuild build -quiet -scheme CerebryteCryptoCore -destination 'generic/platform=iOS' \
  -derivedDataPath "$derived" CODE_SIGNING_ALLOWED=NO
object="$derived/Build/Products/Debug-iphoneos/CerebryteCryptoCore.o"
# Read whole before grep, so grep -q stopping early cannot fail the pipe.
symbols=$(nm "$object")
imports=$(nm -u "$object")
demangled=$(xcrun swift-demangle <<< "$imports")
text=$(strings "$object")

# The Secure Enclave signer's tag shows this is the object that signs.
if ! grep -q 'cerebryte-secure-enclave-signing-key-v1' <<< "$text"; then
  echo "The device build has no Secure Enclave signer: is $object the module?" >&2
  exit 1
fi
if grep -q 'SimulatorSigners' <<< "$symbols" ||
  grep -q 'cerebryte-simulator-signing-key' <<< "$text"; then
  echo "The device build holds the simulator's software signer." >&2
  exit 1
fi
# CryptoKit's software signing keys. A Secure Enclave key's names start
# CryptoKit.SecureEnclave., which the boundary keeps out.
software='(^|[^.[:alnum:]_])CryptoKit\.(MLDSA(44|65|87)|P(256|384|521)\.Signing|Curve25519\.Signing)\.PrivateKey([^[:alnum:]_]|$)'
if found=$(grep -E "$software" <<< "$demangled") ||
  found=$(grep -E '^_SecKey(CreateRandomKey|CreateWithData|CreateSignature)$' <<< "$imports"); then
  echo "The device build uses a software signing key:" >&2
  echo "$found" >&2
  exit 1
fi
echo "The device build signs only in the Secure Enclave."
