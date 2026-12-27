# libcerebryte_crypto.so: the JNI shim over BoringSSL's libcrypto, linked in statically. BoringSSL
# comes from the release tarball boringssl.json pins, which FetchContent downloads and refuses
# unless its sha256 matches. The library exports only its JNI functions.
cmake_minimum_required(VERSION 3.31)
project(cerebryte_crypto LANGUAGES C CXX)

# A change to the pin reconfigures the build, so the next build downloads and checks the release
# it names rather than keeping the one already fetched.
set_property(
  DIRECTORY
  APPEND
  PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/boringssl.json"
)
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/boringssl.json" BORINGSSL_PIN)
string(JSON BORINGSSL_URL GET "${BORINGSSL_PIN}" url)
string(JSON BORINGSSL_SHA256 GET "${BORINGSSL_PIN}" sha256)

include(FetchContent)
# BoringSSL's tests need Go and are not wanted here. EXCLUDE_FROM_ALL keeps BoringSSL's targets out
# of CMake's default build, but the Android Gradle plugin builds targets by name: build.gradle names
# cerebryte_crypto alone, so only it and the libcrypto it links are built, not libssl or bssl.
set(BUILD_TESTING OFF)
FetchContent_Declare(
  boringssl
  URL "${BORINGSSL_URL}"
  URL_HASH "SHA256=${BORINGSSL_SHA256}"
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  EXCLUDE_FROM_ALL
)
FetchContent_MakeAvailable(boringssl)

add_library(cerebryte_crypto SHARED src/main/cpp/cerebryte_crypto.cc)
target_link_libraries(cerebryte_crypto PRIVATE crypto)
set_target_properties(
  cerebryte_crypto
  PROPERTIES CXX_STANDARD 17
             CXX_STANDARD_REQUIRED ON
             CXX_VISIBILITY_PRESET hidden
             VISIBILITY_INLINES_HIDDEN ON
             LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/main/cpp/exports.map"
)
target_compile_options(
  cerebryte_crypto PRIVATE -Wall -Wextra -Werror -fno-exceptions -fno-rtti -ffunction-sections
                           -fdata-sections
)
# The version script exports the JNI functions and hides every other symbol, BoringSSL's included.
# Unused sections are dropped, and the segments are aligned for devices with 16 KB pages.
target_link_options(
  cerebryte_crypto
  PRIVATE
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/main/cpp/exports.map"
  -Wl,--gc-sections
  -Wl,--no-undefined
  -Wl,-z,max-page-size=16384
)
