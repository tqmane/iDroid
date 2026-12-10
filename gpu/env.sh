# SPDX-License-Identifier: GPL-3.0-or-later

# Sourced by the GPU scripts (bash): where things are, and the NDK's compilers for Android
# arm64 as cargo and the C builds want them.
#   IDROID_GPU_SRC  the directory holding the reims-vgpu and metal2vulkan working copies,
#                   side by side (default work/src; scripts/gpu-sources.sh makes them)
#   ANDROID_NDK     NDK 29
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
GPU_SRC=${IDROID_GPU_SRC:-$REPO/work/src}
RVG=$GPU_SRC/reims-vgpu
M2V=$GPU_SRC/metal2vulkan
GPU_OUT=$REPO/build/gpu
# On the device: the host, its library and its files; guests' scratch for the tests.
GPU_DEV=/data/local/tmp/idroid-gpu
NDK=${ANDROID_NDK:-$HOME/dev/env/android-sdk/ndk/29.0.14206865}
NDK_BIN=$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$NDK_BIN/aarch64-linux-android33-clang
export CC_aarch64_linux_android=$NDK_BIN/aarch64-linux-android33-clang
export CXX_aarch64_linux_android=$NDK_BIN/aarch64-linux-android33-clang++
export AR_aarch64_linux_android=$NDK_BIN/llvm-ar

# gpu_target: where iOS lives on the device, as scripts/device.sh has it: IDROID_TARGET=shell
# (/data/local/tmp/idroid, adb's shell user; the default) or app (the app's data directory,
# reached as the app's user with run-as). Gives device.sh's D, AS, IK, dsh and dpush, and
#   IOS_LOG   ikernel's log of a boot there      HOST_LOG  the GPU's host's
# and ends the script where that place has no firmware.
gpu_target() {
    : "${ANDROID_SERIAL:?the device}"
    . "$REPO/scripts/device.sh"
    if [ "${IDROID_TARGET:-shell}" = app ]; then
        IOS_LOG=$D/ikernel.log HOST_LOG=$D/gpu-host.log
    else
        IOS_LOG=$D/boot.log HOST_LOG=$GPU_DEV/host.log
    fi
    if ! dsh "[ -e $D/root/sbin/launchd ]"; then
        echo "no firmware in $D/root on $ANDROID_SERIAL (IDROID_TARGET=${IDROID_TARGET:-shell}; app: the app's own)" >&2
        exit 1
    fi
}
