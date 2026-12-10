# SPDX-License-Identifier: GPL-3.0-or-later

# Sourced by the scripts that set a device up. Where iOS lives on the device:
#   IDROID_TARGET=shell (default)  /data/local/tmp/idroid, run by adb's shell user
#   IDROID_TARGET=app              the app's data directory, run by the app (dev.idroid.panel)
# Defines D (the directory holding root/, disks/, logs), IK (ikernel there), and
#   dsh 'commands'      run shell commands on the device as the owner of D
#   dpush LOCAL REMOTE  copy a local file to a path the owner of D can write
#   dput LOCAL REMOTE   the same for a program: only where the one there differs, put in place
#                       whole (a process running the old one keeps it), executable
#   dsystem             true while the system of D runs (launchd under ikernel)
#   dstop PATH...       ends the owner's processes running these programs (what an earlier
#                       test left; only the owner's are looked at: the whole of /proc takes
#                       seconds as the app's user)
# and DEV, the developer's directory under the app target ($D/dev): a build's own ikernel can
# run from there as the app's user (run-as may execute the app's files, the app itself may
# not), beside the package's.
export ANDROID_SERIAL="${ANDROID_SERIAL:-emulator-5554}"
PKG=dev.idroid.panel
STAGE=/data/local/tmp/idroid
if [ "${IDROID_TARGET:-shell}" = app ]; then
  D=/data/user/0/$PKG/files
  # The app is debuggable: run-as gives its identity (files in its data directory can
  # only be made by it). ikernel is the native library the package manager unpacked.
  AS="run-as $PKG"
  DEV=$D/dev
  IK="$(adb shell pm path $PKG | tr -d '\r' | sed -n 's|^package:\(.*\)/base.apk$|\1|p')/lib/arm64/libikernel.so"
  dpush() {
    adb push -q "$1" "/data/local/tmp/idroid-push.$$" >/dev/null
    dsh "cp /data/local/tmp/idroid-push.$$ '$2'"
    adb shell rm -f "/data/local/tmp/idroid-push.$$"
  }
else
  D=$STAGE
  AS=
  IK=$D/ikernel
  DEV=$D
  dpush() { adb push -q "$1" "$2" >/dev/null; }
fi
dsh() { printf '%s\n' "$1" | adb shell $AS sh; }
dput() {
  [ "$(dsh "md5sum '$2' 2>/dev/null" | cut -d' ' -f1)" = "$(md5 -q "$1" 2>/dev/null || md5sum "$1" | cut -d' ' -f1)" ] && return 0
  adb push -q "$1" "/data/local/tmp/idroid-push.$$" >/dev/null
  dsh "cp /data/local/tmp/idroid-push.$$ '$2.new' && chmod 755 '$2.new' && mv '$2.new' '$2'"
  adb shell rm -f "/data/local/tmp/idroid-push.$$"
}
dstop() {
  dsh 'for p in $(ps -o pid= -u $(id -u)); do e=$(readlink /proc/$p/exe 2>/dev/null); for x in '"$*"'; do case "$e" in $x|"$x (deleted)") kill -9 $p 2>/dev/null;; esac; done; done'
}
dsystem() {
  [ -n "$(dsh 'for p in $(ps -o pid= -u $(id -u)); do case "$(readlink /proc/$p/exe 2>/dev/null)" in */libikernel.so*|'"$STAGE"'/ikernel*) grep -q -a launchd /proc/$p/cmdline 2>/dev/null && echo $p;; esac; done' | head -1)" ]
}
# Ends every guest process on the device (both targets: only the owner sees its own).
# Repeats until a pass finds none: processes forked while a pass runs are missed by it.
# (The owner's processes alone are looked at: all of /proc takes seconds as the app's user.)
dkill() {
  adb shell am force-stop $PKG
  for as in "" "run-as $PKG"; do
    printf '%s\n' 'i=0; n=1; while [ $n -gt 0 ] && [ $i -lt 20 ]; do n=0; i=$((i+1)); for p in $(ps -o pid= -u $(id -u)); do for t in /proc/$p/task/*; do case "$(readlink $t/exe 2>/dev/null)" in */ikernel*|*/libikernel.so) kill -9 $p 2>/dev/null; n=$((n+1)); break;; esac; done; done; done' | adb shell $as sh 2>/dev/null || true
  done
}
