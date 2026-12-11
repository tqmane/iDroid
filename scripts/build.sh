#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds ikernel for Android arm64 into build/android (iphone), build/android-ipad (ipad),
# or build/android-ipadpro (ipadpro).
set -e
cd "$(dirname "$0")/.."
DEVICE="${IDROID_DEVICE:-iphone}"
case "$DEVICE" in
  iphone) B="build/android"; IPAD_OPT="OFF"; IPAD_PRO_OPT="OFF" ;;
  ipad)   B="build/android-ipad"; IPAD_OPT="ON"; IPAD_PRO_OPT="OFF" ;;
  ipadpro) B="build/android-ipadpro"; IPAD_OPT="OFF"; IPAD_PRO_OPT="ON" ;;
  *) echo "build.sh: unknown IDROID_DEVICE '$DEVICE' (expected iphone, ipad or ipadpro)" >&2; exit 2 ;;
esac
NDK="${ANDROID_NDK:-$HOME/dev/env/android-sdk/ndk/29.0.14206865}"
cmake -S . -B "$B" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-33 \
  -DIDROID_IPAD="$IPAD_OPT" -DIDROID_IPAD_PRO="$IPAD_PRO_OPT" >/dev/null
cmake --build "$B"
