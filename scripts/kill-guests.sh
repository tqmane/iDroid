#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Kills every guest process: they show the guest program's name, so match the binary
# (through any thread: an exited main thread has no exe link). Repeats until a pass finds
# none: processes forked while a pass runs are missed by it.
i=0; n=1
while [ $n -gt 0 ] && [ $i -lt 20 ]; do
  n=0; i=$((i + 1))
  for p in /proc/[0-9]*; do
    for t in "$p"/task/*; do
      case "$(readlink "$t/exe" 2>/dev/null)" in
        */ikernel*) kill -9 "${p#/proc/}" 2>/dev/null; n=$((n + 1)); break ;;
      esac
    done
  done
done
