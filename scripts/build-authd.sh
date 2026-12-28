#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the native local Apple authentication daemon (authd/) against pinned
# MIT apple-auth v0.1.6 (with arbitrary-DSID Store V1 MD + FairPlay keybag patch) and Mbed TLS 3.6.2.
#   scripts/build-authd.sh android   -> build/authd/idroidauthd (+ LICENSES.txt)
#   scripts/build-authd.sh host      -> build/authd-host/idroidauthd
#   scripts/build-authd.sh test      -> build & run build/authd-host/authd_test
set -eu
cd "$(dirname "$0")/.."

MODE="${1:-android}"
case "$MODE" in
  android|host|test) ;;
  *) echo "usage: scripts/build-authd.sh [android|host|test]" >&2; exit 1 ;;
esac

APPLE_AUTH_VER="0.1.6"
APPLE_AUTH_URL="https://github.com/apple-auth/apple-auth/archive/refs/tags/v${APPLE_AUTH_VER}.tar.gz"
APPLE_AUTH_SHA256="d749d2d9e086c4bdd56d3682c57eca5676453bf2b092d1ddaa76fe64fd97e703"

MBEDTLS_VER="3.6.2"
MBEDTLS_URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VER}/mbedtls-${MBEDTLS_VER}.tar.bz2"
MBEDTLS_SHA256="8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca"

PATCH_FILE="$PWD/authd/patches/apple-auth-store-v1-md.patch"
DL_DIR="$PWD/work/authd-dl"
if [ "$MODE" = "android" ]; then
  DEPS_DIR="$PWD/build/authd/deps/android"
  OUT_DIR="$PWD/build/authd"
  TARGET_TAG="android"
else
  DEPS_DIR="$PWD/build/authd/deps/host"
  OUT_DIR="$PWD/build/authd-host"
  TARGET_TAG="host"
fi

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

fetch_checked() {
  url="$1"
  dst="$2"
  want="$3"
  if [ -f "$dst" ]; then
    got="$(sha256_file "$dst")"
    if [ "$got" = "$want" ]; then
      return 0
    fi
    rm -f "$dst"
  fi
  mkdir -p "$(dirname "$dst")"
  tmp="${dst}.tmp"
  rm -f "$tmp"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$tmp" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$tmp" "$url"
  else
    echo "build-authd.sh: need curl or wget to download $url" >&2
    exit 1
  fi
  got="$(sha256_file "$tmp")"
  if [ "$got" != "$want" ]; then
    rm -f "$tmp"
    echo "build-authd.sh: SHA-256 mismatch for $url (got $got, want $want)" >&2
    exit 1
  fi
  mv -f "$tmp" "$dst"
}

CMAKE_ARGS=""
if [ "$MODE" = "android" ]; then
  SDK="${ANDROID_HOME:-$HOME/dev/env/android-sdk}"
  NDK="${ANDROID_NDK:-$SDK/ndk/29.0.14206865}"
  if [ ! -d "$NDK" ]; then
    echo "build-authd.sh: missing Android NDK at $NDK" >&2
    exit 1
  fi
  HOST_PREBUILT="$(ls "$NDK/toolchains/llvm/prebuilt" | head -1)"
  TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$HOST_PREBUILT"
  CXX="$TOOLCHAIN/bin/aarch64-linux-android29-clang++"
  STRIP="$TOOLCHAIN/bin/llvm-strip"
  NDK_TAG="$(basename "$NDK")"
  CMAKE_TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
  CMAKE_EXTRA="android"
else
  CXX="${CXX:-c++}"
  STRIP="${STRIP:-strip}"
  NDK_TAG="host"
  CMAKE_EXTRA="host"
fi

STAMP_KEY="$(printf '%s\n%s\n%s\n%s\n' "$APPLE_AUTH_SHA256" "$MBEDTLS_SHA256" "$NDK_TAG" "$(sha256_file "$PATCH_FILE")" | (sha256sum 2>/dev/null || shasum -a 256) | awk '{print $1}')"
STAMP_FILE="$DEPS_DIR/.stamp"

GEN=""
if command -v ninja >/dev/null 2>&1; then
  GEN="-G Ninja"
fi

if [ ! -f "$STAMP_FILE" ] || [ "$(cat "$STAMP_FILE" 2>/dev/null || true)" != "$STAMP_KEY" ] || \
   [ ! -f "$DEPS_DIR/lib/libapple_auth.a" ] || [ ! -f "$DEPS_DIR/lib/libmbedtls.a" ] || \
   [ ! -f "$DEPS_DIR/lib/libmbedx509.a" ] || [ ! -f "$DEPS_DIR/lib/libmbedcrypto.a" ]; then
  echo "build-authd.sh: building dependencies ($TARGET_TAG)..."
  AA_TAR="$DL_DIR/apple-auth-${APPLE_AUTH_VER}.tar.gz"
  MB_TAR="$DL_DIR/mbedtls-${MBEDTLS_VER}.tar.bz2"
  fetch_checked "$APPLE_AUTH_URL" "$AA_TAR" "$APPLE_AUTH_SHA256"
  fetch_checked "$MBEDTLS_URL" "$MB_TAR" "$MBEDTLS_SHA256"

  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT

  tar -xjf "$MB_TAR" -C "$WORK"
  tar -xzf "$AA_TAR" -C "$WORK"
  (cd "$WORK/apple-auth-${APPLE_AUTH_VER}" && patch -p1 < "$PATCH_FILE")

  rm -rf "$DEPS_DIR"
  mkdir -p "$DEPS_DIR/lib" "$DEPS_DIR/include" "$DEPS_DIR/licenses"

  if [ "$CMAKE_EXTRA" = "android" ]; then
    # shellcheck disable=SC2086
    cmake $GEN -S "$WORK/mbedtls-${MBEDTLS_VER}" -B "$WORK/build-mbedtls" \
      -DCMAKE_TOOLCHAIN_FILE="$CMAKE_TOOLCHAIN" \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-29 \
      -DANDROID_STL=c++_static \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DCMAKE_INSTALL_PREFIX="$DEPS_DIR" \
      -DENABLE_TESTING=OFF \
      -DENABLE_PROGRAMS=OFF \
      -DMBEDTLS_FATAL_WARNINGS=OFF
  else
    # shellcheck disable=SC2086
    cmake $GEN -S "$WORK/mbedtls-${MBEDTLS_VER}" -B "$WORK/build-mbedtls" \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DCMAKE_INSTALL_PREFIX="$DEPS_DIR" \
      -DENABLE_TESTING=OFF \
      -DENABLE_PROGRAMS=OFF \
      -DMBEDTLS_FATAL_WARNINGS=OFF
  fi
  cmake --build "$WORK/build-mbedtls" -j "$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  cmake --install "$WORK/build-mbedtls"

  if [ "$CMAKE_EXTRA" = "android" ]; then
    # shellcheck disable=SC2086
    cmake $GEN -S "$WORK/apple-auth-${APPLE_AUTH_VER}" -B "$WORK/build-aa" \
      -DCMAKE_TOOLCHAIN_FILE="$CMAKE_TOOLCHAIN" \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-29 \
      -DANDROID_STL=c++_static \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DCMAKE_PREFIX_PATH="$DEPS_DIR" \
      -DCMAKE_FIND_ROOT_PATH="$DEPS_DIR" \
      -DCMAKE_INSTALL_PREFIX="$DEPS_DIR" \
      -DBUILD_SHARED_LIBS=OFF \
      -DAPPLE_AUTH_WITH_CLIENT=OFF \
      -DAPPLE_AUTH_WITH_CURL=OFF \
      -DAPPLE_AUTH_WITH_DOWNLOADS=OFF \
      -DAPPLE_AUTH_BUILD_EXAMPLES=OFF
  else
    # shellcheck disable=SC2086
    cmake $GEN -S "$WORK/apple-auth-${APPLE_AUTH_VER}" -B "$WORK/build-aa" \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DCMAKE_PREFIX_PATH="$DEPS_DIR" \
      -DCMAKE_INSTALL_PREFIX="$DEPS_DIR" \
      -DBUILD_SHARED_LIBS=OFF \
      -DAPPLE_AUTH_WITH_CLIENT=OFF \
      -DAPPLE_AUTH_WITH_CURL=OFF \
      -DAPPLE_AUTH_WITH_DOWNLOADS=OFF \
      -DAPPLE_AUTH_BUILD_EXAMPLES=OFF
  fi
  cmake --build "$WORK/build-aa" --target apple_auth -j "$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  cmake --install "$WORK/build-aa" --component Unspecified 2>/dev/null || true
  # Ensure static library and headers are present even if install component differs.
  cp -f "$WORK/build-aa/libapple_auth.a" "$DEPS_DIR/lib/"
  cp -Rf "$WORK/apple-auth-${APPLE_AUTH_VER}/include/apple_auth" "$DEPS_DIR/include/"
  if [ -f "$WORK/build-aa/include/apple_auth/export.h" ]; then
    cp -f "$WORK/build-aa/include/apple_auth/export.h" "$DEPS_DIR/include/apple_auth/"
  fi
  cp -f "$WORK/apple-auth-${APPLE_AUTH_VER}/LICENSE" "$DEPS_DIR/licenses/apple-auth-LICENSE"
  cp -f "$WORK/mbedtls-${MBEDTLS_VER}/LICENSE" "$DEPS_DIR/licenses/mbedtls-LICENSE"
  printf '%s\n' "$STAMP_KEY" > "$STAMP_FILE"
  rm -rf "$WORK"
  trap - EXIT
fi

mkdir -p "$OUT_DIR"
{
  echo "== apple-auth ${APPLE_AUTH_VER} (MIT)"
  cat "$DEPS_DIR/licenses/apple-auth-LICENSE"
  echo
  echo "== Mbed TLS ${MBEDTLS_VER} (Apache-2.0 OR GPL-2.0-or-later)"
  cat "$DEPS_DIR/licenses/mbedtls-LICENSE"
  echo
} > "$OUT_DIR/LICENSES.txt"

SRCS="authd/util.cpp authd/tls_client.cpp authd/corefp_bridge.cpp authd/service.cpp"
if [ "$MODE" = "android" ]; then
  "$CXX" -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -fPIE -pie \
    -fvisibility=hidden -Wl,--exclude-libs,ALL \
    -DAPPLE_AUTH_STATIC_DEFINE \
    -Iauthd -I"$DEPS_DIR/include" \
    $SRCS authd/main.cpp \
    "$DEPS_DIR/lib/libapple_auth.a" \
    "$DEPS_DIR/lib/libmbedtls.a" \
    "$DEPS_DIR/lib/libmbedx509.a" \
    "$DEPS_DIR/lib/libmbedcrypto.a" \
    -static-libstdc++ -ldl -lm -pthread \
    -o "$OUT_DIR/idroidauthd.unstripped"
  "$STRIP" -o "$OUT_DIR/idroidauthd" "$OUT_DIR/idroidauthd.unstripped"
  rm -f "$OUT_DIR/idroidauthd.unstripped"
  ls -l "$OUT_DIR/idroidauthd"
elif [ "$MODE" = "host" ]; then
  "$CXX" -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter -fPIE -pie \
    -DAPPLE_AUTH_STATIC_DEFINE \
    -Iauthd -I"$DEPS_DIR/include" \
    $SRCS authd/main.cpp \
    "$DEPS_DIR/lib/libapple_auth.a" \
    "$DEPS_DIR/lib/libmbedtls.a" \
    "$DEPS_DIR/lib/libmbedx509.a" \
    "$DEPS_DIR/lib/libmbedcrypto.a" \
    -ldl -lm -pthread \
    -o "$OUT_DIR/idroidauthd"
  ls -l "$OUT_DIR/idroidauthd"
else
  "$CXX" -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter \
    -DAPPLE_AUTH_STATIC_DEFINE \
    -Iauthd -I"$DEPS_DIR/include" \
    $SRCS authd/authd_test.cpp \
    "$DEPS_DIR/lib/libapple_auth.a" \
    "$DEPS_DIR/lib/libmbedtls.a" \
    "$DEPS_DIR/lib/libmbedx509.a" \
    "$DEPS_DIR/lib/libmbedcrypto.a" \
    -ldl -lm -pthread \
    -o "$OUT_DIR/authd_test"
  "$OUT_DIR/authd_test"
fi
