#!/usr/bin/env bash
# Checks libcerebryte_crypto.so as the app's APK ships it for one ABI: every LOAD segment aligned
# to a multiple of 16 KB, as devices with 16 KB pages need, and exactly the shim's JNI functions
# exported, one for each external function BoringSsl.kt declares and nothing else, so BoringSSL's
# symbols stay hidden. Reads the ELF with the newest NDK's LLVM tools.
# Usage: android-native-lib.sh <apk> <abi>
set -euo pipefail

apk=$1
abi=$2
tools=$(printf '%s\n' "$ANDROID_HOME"/ndk/*/toolchains/llvm/prebuilt/*/bin | sort -V | tail -n 1)
test -x "$tools/llvm-readelf" && test -x "$tools/llvm-nm"

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
unzip -q "$apk" "lib/$abi/libcerebryte_crypto.so" -d "$dir"
lib="$dir/lib/$abi/libcerebryte_crypto.so"

aligns=$("$tools/llvm-readelf" -lW "$lib" | awk '$1 == "LOAD" { print $NF }')
if [ -z "$aligns" ]; then
  echo "::error::libcerebryte_crypto.so ($abi) has no LOAD segment" >&2
  exit 1
fi
while read -r align; do
  if (( align % 16384 != 0 )); then
    echo "::error::libcerebryte_crypto.so ($abi) has a LOAD segment aligned to $align, not 16 KB" >&2
    exit 1
  fi
done <<< "$aligns"

exports=$("$tools/llvm-nm" -D --defined-only --format=just-symbols "$lib" | sort)
shim="$(dirname "$0")/../../packages/crypto-native/android/src/main/java/expo/modules/cerebrytecrypto/crypto/BoringSsl.kt"
declared=$(sed -n 's/^ *external fun \([A-Za-z0-9_]*\)(.*/Java_expo_modules_cerebrytecrypto_crypto_BoringSsl_\1/p' "$shim" | sort)
if [ -z "$declared" ] || [ "$exports" != "$declared" ]; then
  echo "::error::libcerebryte_crypto.so ($abi) does not export exactly the shim's JNI functions:" >&2
  diff <(echo "$declared") <(echo "$exports") >&2 || true
  exit 1
fi
echo "libcerebryte_crypto.so ($abi): $(wc -l <<< "$exports" | tr -d ' ') JNI functions exported, one for each in BoringSsl.kt, every LOAD segment aligned to 16 KB"
