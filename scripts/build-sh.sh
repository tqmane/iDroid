#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the pre-bootstrap POSIX maintainer-script shell into build/guest-sh/idroid-sh.
set -eu
cd "$(dirname "$0")/.."
O=build/guest-sh
mkdir -p "$O"
xcrun -sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -O2 -Wall -Wextra \
  guest/sh/idroid-sh.c -o "$O/idroid-sh"
codesign -f -s - "$O/idroid-sh"
ls -l "$O/idroid-sh"
