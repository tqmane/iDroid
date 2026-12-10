#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Puts the speaker's driver (guest/audio, built by scripts/build-audio.sh) where the phone's
# audio server looks for drivers that are not Apple's: /Library/Audio/Plug-Ins/HAL in the
# root on the device (IDROID_TARGET as for scripts/device.sh). Without it iOS has no audio
# device and plays into nothing.
set -e
cd "$(dirname "$0")/.."
. scripts/device.sh
B=build/guest-audio/iDroidAudio.driver
if [ ! -f "$B/iDroidAudio" ]; then
  echo "no sound: scripts/build-audio.sh has not run" >&2
  exit 0
fi
H="$D/root/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"
dsh "mkdir -p '$H'"
dpush "$B/iDroidAudio" "$H/iDroidAudio"
dpush "$B/Info.plist" "$H/Info.plist"
