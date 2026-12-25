#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

set -eu
cd "$(dirname "$0")/.."
O=build/guest-anisette
mkdir -p "$O"
T=$(mktemp -d "$O/.build.XXXXXX")
trap 'rm -rf "$T"' EXIT
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -dynamiclib -O2 -Wall -fobjc-arc \
  -framework Foundation -framework Security -lobjc -lz \
  -install_name /usr/libexec/libidroid-anisette.dylib \
  guest/anisette/idroid-anisette.m -o "$T/libidroid-anisette.dylib"
codesign -f -s - "$T/libidroid-anisette.dylib"

xcrun -sdk macosx clang -arch arm64e -mmacosx-version-min=27.0 -O2 -Wall -fPIC \
  -c guest/anisette/corefp_lock_guard.c -o "$T/corefp_lock_guard.o"
xcrun -sdk macosx clang -arch arm64e -mmacosx-version-min=27.0 -dynamiclib -O2 -Wall -fobjc-arc \
  -framework Foundation -framework Security -lobjc -lz \
  -install_name /usr/libexec/libidroid-anisette.dylib \
  guest/anisette/idroid-anisette.m "$T/corefp_lock_guard.o" -o "$T/libidroid-anisette-mac.dylib"
codesign -f -s - "$T/libidroid-anisette-mac.dylib"

mv -f "$T/libidroid-anisette.dylib" "$O/libidroid-anisette.dylib"
mv -f "$T/libidroid-anisette-mac.dylib" "$O/libidroid-anisette-mac.dylib"
