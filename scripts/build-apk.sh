#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the Android app (app/) into build/apk/idroid.apk (IDROID_DEVICE=iphone, default),
# build/apk-ipad/idroid-ipad.apk (IDROID_DEVICE=ipad), or
# build/apk-ipadpro/idroid-ipadpro.apk (IDROID_DEVICE=ipadpro) with the SDK's command line tools (no Gradle).
# When IDROID_REQUIRE_FULL=1 is set, every optional layer (GPU, fwprep, audio, installer, Irisin)
# must be present or the build fails.
set -e
cd "$(dirname "$0")/.."
DEVICE="${IDROID_DEVICE:-iphone}"
REQUIRE_FULL="${IDROID_REQUIRE_FULL:-0}"
SDK="${ANDROID_HOME:-$HOME/dev/env/android-sdk}"
BT="$SDK/build-tools/$(ls "$SDK/build-tools" | sort -V | tail -1)"
if [ -f "$SDK/platforms/android-36/android.jar" ]; then
  JAR="$SDK/platforms/android-36/android.jar"
else
  JAR="$(ls "$SDK"/platforms/android-*/android.jar | sort -V | tail -1)"
fi

# The version, from git: the name is the last tag's ("v0.3" makes 0.3), with what came after
# it as git describe says it ("0.3-2-gabc1234", "-dirty" with uncommitted changes); the code
# is the number of commits, which only grows. Without git (a source archive) VERSION_NAME and
# VERSION_CODE give them.
if [ -z "$VERSION_NAME" ]; then
  VERSION_NAME="$(git describe --tags --match 'v[0-9]*' --dirty 2>/dev/null | sed 's/^v//')"
  [ -n "$VERSION_NAME" ] || VERSION_NAME="0.2-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi
if [ -z "$VERSION_CODE" ]; then
  VERSION_CODE="$(git rev-list --count HEAD 2>/dev/null)"
  [ -n "$VERSION_CODE" ] && [ "$VERSION_CODE" -ge 3 ] || VERSION_CODE=3
fi

case "$DEVICE" in
  iphone)
    O="build/apk"
    IKERNEL="build/android/ikernel"
    GPU_HOST_DIR="build/gpu/host"
    OUT_APK="$O/idroid.apk"
    COPY_APK="$O/idroid-iphone.apk"
    EXTRA_CFLAGS=""
    ;;
  ipad)
    O="build/apk-ipad"
    IKERNEL="build/android-ipad/ikernel"
    GPU_HOST_DIR="build/gpu/host-ipad"
    OUT_APK="$O/idroid-ipad.apk"
    COPY_APK=""
    EXTRA_CFLAGS="-DIDROID_IPAD=1"
    ;;
  ipadpro)
    O="build/apk-ipadpro"
    IKERNEL="build/android-ipadpro/ikernel"
    GPU_HOST_DIR="build/gpu/host-ipadpro"
    OUT_APK="$O/idroid-ipadpro.apk"
    COPY_APK=""
    EXTRA_CFLAGS="-DIDROID_IPAD_PRO=1"
    ;;
  *)
    echo "build-apk.sh: unknown IDROID_DEVICE '$DEVICE' (expected iphone, ipad or ipadpro)" >&2
    exit 2
    ;;
esac

# The kernel is built where it is missing or older than its sources: packaging a stale one
# ships none of its fixes (the apk carries the kernel, and a running system only picks a new
# one up on the versioned reboot).
if [ ! -f "$IKERNEL" ] || [ -n "$(find kernel -name '*.cpp' -o -name '*.h' -newer "$IKERNEL" 2>/dev/null | head -1)" ]; then
  IDROID_DEVICE="$DEVICE" scripts/build.sh || { echo "build-apk.sh: the kernel's build failed" >&2; exit 1; }
fi
[ -f "$IKERNEL" ] || { echo "build-apk.sh: missing $IKERNEL (run IDROID_DEVICE=$DEVICE scripts/build.sh)" >&2; exit 1; }

rm -rf "$O" && mkdir -p "$O/classes" "$O/dex" "$O/gen/dev/idroid/panel"
"$BT/aapt2" compile --dir app/res -o "$O/res.zip"

if [ "$DEVICE" = ipad ]; then
  mkdir -p "$O/ipad-res/values" "$O/ipad-res/values-zh" "$O/ipad-res/values-ja" "$O/ipad-res/xml"
  cat > "$O/ipad-res/values/ipad_strings.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">iDroid (iPad)</string>
    <string name="status_first_boot">Starting iPadOS for the first time</string>
    <string name="status_failed">iPadOS did not start</string>
    <string name="welcome_title">Welcome to iDroid (iPad)</string>
    <string name="welcome_body">iDroid runs the system of an iPad, iPadOS, inside this app.\n\nBefore the first start the app checks this device, then downloads the iPadOS firmware from Apple\'s servers (about %1$s) and prepares it. The firmware is Apple\'s software: by downloading it you agree to use it under Apple\'s license.\n\nThis takes a while once. You can leave the app during the download.</string>
    <string name="firmware_title">iPadOS firmware</string>
    <string name="firmware_body">iPadOS %1$s (%2$s) for %3$s, from Apple\'s servers: %4$s to download, only the parts iDroid uses.</string>
    <string name="notification_title">Downloading the iPadOS firmware</string>
    <string name="notification_title_install">Preparing the iPadOS firmware</string>
    <string name="vm_notification_title">iPadOS is running</string>
    <string name="first_boot_start">Start iPadOS</string>
    <string name="ipa_target">Install in iPadOS</string>
    <string name="local_hint">Select the original iPad mini (6th gen) 27.2.1 IPSW from local storage. Small Apple key requests may still be needed.</string>
    <string name="about_body">iDroid runs the system of an iPad, iPadOS, inside an Android app, directly on this device\'s processor.</string>
</resources>
XML
  cat > "$O/ipad-res/values-zh/ipad_strings.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">iDroid (iPad)</string>
    <string name="status_first_boot">正在首次启动 iPadOS</string>
    <string name="status_failed">iPadOS 没有启动</string>
    <string name="welcome_title">欢迎使用 iDroid (iPad)</string>
    <string name="firmware_title">iPadOS 固件</string>
    <string name="vm_notification_title">iPadOS 正在运行</string>
    <string name="first_boot_start">启动 iPadOS</string>
    <string name="ipa_target">安装到 iPadOS</string>
    <string name="local_hint">从本地存储选择原版 iPad mini（第 6 代）27.2.1 IPSW 固件包（仍可能向 Apple 请求少量解密密钥）。</string>
    <string name="about_body">iDroid 在 Android 应用里直接用这台设备的处理器运行 iPad 的系统 iPadOS。</string>
</resources>
XML
  cat > "$O/ipad-res/values-ja/ipad_strings.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">iDroid (iPad)</string>
    <string name="status_first_boot">iPadOS を初回起動しています</string>
    <string name="status_failed">iPadOS を起動できませんでした</string>
    <string name="welcome_title">iDroid (iPad) へようこそ</string>
    <string name="welcome_body">iDroid は iPad のシステムである iPadOS をこのアプリ内で直接実行します。\n\n初回起動の前に端末の互換性を確認し、Apple のサーバーから iPadOS ファームウェア（約 %1$s）をダウンロードして展開します。ファームウェアは Apple のソフトウェアであり、ダウンロードすることで Apple のライセンス条件に同意したものとみなされます。\n\n初回のみ時間がかかりますが、ダウンロード中は他のアプリに切り替えても構いません。</string>
    <string name="firmware_title">iPadOS ファームウェア</string>
    <string name="firmware_body">%3$s 向け iPadOS %1$s (%2$s) を Apple のサーバーから必要な部分のみダウンロードします（計 %4$s）。</string>
    <string name="notification_title">iPadOS ファームウェアをダウンロード中</string>
    <string name="notification_title_install">iPadOS ファームウェアを準備中</string>
    <string name="vm_notification_title">iPadOS を実行中</string>
    <string name="first_boot_start">iPadOS を起動</string>
    <string name="ipa_target">iPadOS にインストール</string>
    <string name="local_hint">端末内の iPad mini（第6世代）27.2.1 用 IPSW ファイルを選択してください（復号鍵取得のため少量の通信が必要な場合があります）。</string>
    <string name="about_body">iDroid は iPad のシステムである iPadOS を Android アプリ内で、この端末のプロセッサ上で直接実行します。</string>
</resources>
XML
  sed 's/android:targetPackage="dev.idroid.panel"/android:targetPackage="dev.idroid.panel.ipad"/' \
    app/res/xml/shortcuts.xml > "$O/ipad-res/xml/shortcuts.xml"
  sed -e 's/android:authorities="dev.idroid.panel.logs"/android:authorities="dev.idroid.panel.ipad.logs"/' \
      -e 's/android:taskAffinity="dev.idroid.panel.settings"/android:taskAffinity="dev.idroid.panel.ipad.settings"/' \
    app/AndroidManifest.xml > "$O/AndroidManifest.xml"
  "$BT/aapt2" compile --dir "$O/ipad-res" -o "$O/ipad-res.zip"
  "$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest "$O/AndroidManifest.xml" \
    --rename-manifest-package dev.idroid.panel.ipad --custom-package dev.idroid.panel \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
    --java "$O/gen" -R "$O/ipad-res.zip" "$O/res.zip"
  cat > "$O/gen/dev/idroid/panel/DeviceConfig.java" << 'JAVA'
package dev.idroid.panel;

final class DeviceConfig {
    static final String APP_PACKAGE = "dev.idroid.panel.ipad";
    static final String VERSION = "27.2.1", BUILD = "24B156", DEVICE = "iPad14,1", DEVICE_NAME = "iPad mini (6th gen)";
    static final String URL_IPSW = "https://updates.cdn-apple.com/2026FallFCS/3817acb0-03ca-45b0-9e74-e37622c5d7a6/"
            + "iPad_Fall_2021_27.2.1_24B156_Restore.ipsw";
    static final long IPSW_SIZE = 11076975641L;
    static final String SYSTEM = "141-10472-224.dmg.aea", CRYPTEX = "141-09336-234.dmg.aea",
            DEVICE_TREE = "Firmware/all_flash/DeviceTree.j310ap.im4p";
    static final long[] SIZES = {40094L, 2415919104L, 8053063680L};
    static final long[] WEIGHTS = {13_900_000_000L, 7_641_786_443L, 1_500_000_000L, 10_000_000L, 300_000_000L};
    static final int PANEL_WIDTH = 1488, PANEL_HEIGHT = 2266, PANEL_PORT = 27044;
    static final String GPU_SOCKET = "@dev.idroid.panel.ipad.gpu";
    private DeviceConfig() { }
}
JAVA
elif [ "$DEVICE" = ipadpro ]; then
  mkdir -p "$O/ipad-res/values" "$O/ipad-res/values-zh" "$O/ipad-res/values-ja" "$O/ipad-res/xml"
  cat > "$O/ipad-res/values/ipad_strings.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">iDroid (iPad Pro)</string>
    <string name="status_first_boot">Starting iPadOS for the first time</string>
    <string name="status_failed">iPadOS did not start</string>
    <string name="welcome_title">Welcome to iDroid (iPad Pro)</string>
    <string name="welcome_body">iDroid runs the system of an iPad, iPadOS, inside this app.\n\nBefore the first start the app checks this device, then downloads the iPadOS firmware from Apple\'s servers (about %1$s) and prepares it. The firmware is Apple\'s software: by downloading it you agree to use it under Apple\'s license.\n\nThis takes a while once. You can leave the app during the download.</string>
    <string name="firmware_title">iPadOS firmware</string>
    <string name="firmware_body">iPadOS %1$s (%2$s) for %3$s, from Apple\'s servers: %4$s to download, only the parts iDroid uses.</string>
    <string name="notification_title">Downloading the iPadOS firmware</string>
    <string name="notification_title_install">Preparing the iPadOS firmware</string>
    <string name="vm_notification_title">iPadOS is running</string>
    <string name="first_boot_start">Start iPadOS</string>
    <string name="ipa_target">Install in iPadOS</string>
    <string name="local_hint">Select the original iPad Pro (12.9-inch, 6th gen) 27.2.1 IPSW from local storage. Small Apple key requests may still be needed.</string>
    <string name="about_body">iDroid runs the system of an iPad, iPadOS, inside an Android app, directly on this device\'s processor.</string>
</resources>
XML
  cat > "$O/ipad-res/values-zh/ipad_strings.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">iDroid (iPad Pro)</string>
    <string name="status_first_boot">正在首次启动 iPadOS</string>
    <string name="status_failed">iPadOS 没有启动</string>
    <string name="welcome_title">欢迎使用 iDroid (iPad Pro)</string>
    <string name="firmware_title">iPadOS 固件</string>
    <string name="vm_notification_title">iPadOS 正在运行</string>
    <string name="first_boot_start">启动 iPadOS</string>
    <string name="ipa_target">安装到 iPadOS</string>
    <string name="local_hint">从本地存储选择原版 iPad Pro（12.9 英寸，第 6 代）27.2.1 IPSW 固件包（仍可能向 Apple 请求少量解密密钥）。</string>
    <string name="about_body">iDroid 在 Android 应用里直接用这台设备的处理器运行 iPad 的系统 iPadOS。</string>
</resources>
XML
  cat > "$O/ipad-res/values-ja/ipad_strings.xml" << 'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">iDroid (iPad Pro)</string>
    <string name="status_first_boot">iPadOS を初回起動しています</string>
    <string name="status_failed">iPadOS を起動できませんでした</string>
    <string name="welcome_title">iDroid (iPad Pro) へようこそ</string>
    <string name="welcome_body">iDroid は iPad のシステムである iPadOS をこのアプリ内で直接実行します。\n\n初回起動の前に端末の互換性を確認し、Apple のサーバーから iPadOS ファームウェア（約 %1$s）をダウンロードして展開します。ファームウェアは Apple のソフトウェアであり、ダウンロードすることで Apple のライセンス条件に同意したものとみなされます。\n\n初回のみ時間がかかりますが、ダウンロード中は他のアプリに切り替えても構いません。</string>
    <string name="firmware_title">iPadOS ファームウェア</string>
    <string name="firmware_body">%3$s 向け iPadOS %1$s (%2$s) を Apple のサーバーから必要な部分のみダウンロードします（計 %4$s）。</string>
    <string name="notification_title">iPadOS ファームウェアをダウンロード中</string>
    <string name="notification_title_install">iPadOS ファームウェアを準備中</string>
    <string name="vm_notification_title">iPadOS を実行中</string>
    <string name="first_boot_start">iPadOS を起動</string>
    <string name="ipa_target">iPadOS にインストール</string>
    <string name="local_hint">端末内の iPad Pro（12.9インチ・第6世代）27.2.1 用 IPSW ファイルを選択してください（復号鍵取得のため少量の通信が必要な場合があります）。</string>
    <string name="about_body">iDroid は iPad のシステムである iPadOS を Android アプリ内で、この端末のプロセッサ上で直接実行します。</string>
</resources>
XML
  sed 's/android:targetPackage="dev.idroid.panel"/android:targetPackage="dev.idroid.panel.ipadpro"/' \
    app/res/xml/shortcuts.xml > "$O/ipad-res/xml/shortcuts.xml"
  sed -e 's/android:authorities="dev.idroid.panel.logs"/android:authorities="dev.idroid.panel.ipadpro.logs"/' \
      -e 's/android:taskAffinity="dev.idroid.panel.settings"/android:taskAffinity="dev.idroid.panel.ipadpro.settings"/' \
    app/AndroidManifest.xml > "$O/AndroidManifest.xml"
  "$BT/aapt2" compile --dir "$O/ipad-res" -o "$O/ipad-res.zip"
  "$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest "$O/AndroidManifest.xml" \
    --rename-manifest-package dev.idroid.panel.ipadpro --custom-package dev.idroid.panel \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
    --java "$O/gen" -R "$O/ipad-res.zip" "$O/res.zip"
  cat > "$O/gen/dev/idroid/panel/DeviceConfig.java" << 'JAVA'
package dev.idroid.panel;

final class DeviceConfig {
    static final String APP_PACKAGE = "dev.idroid.panel.ipadpro";
    static final String VERSION = "27.2.1", BUILD = "24B156", DEVICE = "iPad14,5", DEVICE_NAME = "iPad Pro (12.9-inch, 6th gen)";
    static final String URL_IPSW = "https://updates.cdn-apple.com/2026FallFCS/72d70d37-4e01-4da9-bacd-f29031117c27/"
            + "iPad14,3,iPad14,4,iPad14,5,iPad14,6_27.2.1_24B156_Restore.ipsw";
    static final long IPSW_SIZE = 11723832868L;
    static final String SYSTEM = "141-09563-224.dmg.aea", CRYPTEX = "141-09839-235.dmg.aea",
            DEVICE_TREE = "Firmware/all_flash/DeviceTree.j620ap.im4p";
    static final long[] SIZES = {52215L, 2415919104L, 8388608000L};
    static final long[] WEIGHTS = {14_487_942_246L, 7_641_786_443L, 1_500_000_000L, 10_000_000L, 300_000_000L};
    static final int PANEL_WIDTH = 2048, PANEL_HEIGHT = 2732, PANEL_PORT = 27046;
    static final String GPU_SOCKET = "@dev.idroid.panel.ipadpro.gpu";
    private DeviceConfig() { }
}
JAVA
else
  "$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest app/AndroidManifest.xml --java "$O/gen" \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" "$O/res.zip"
  cat > "$O/gen/dev/idroid/panel/DeviceConfig.java" << 'JAVA'
package dev.idroid.panel;

final class DeviceConfig {
    static final String APP_PACKAGE = "dev.idroid.panel";
    static final String VERSION = "27.2.1", BUILD = "24B156", DEVICE = "iPhone14,7", DEVICE_NAME = "iPhone 14";
    static final String URL_IPSW = "https://updates.cdn-apple.com/2026FallFCS/c88fcdd7-5c0b-4f57-81f3-42fc081327fc/"
            + "iPhone14,7_27.2.1_24B156_Restore.ipsw";
    static final long IPSW_SIZE = 11435790353L;
    static final String SYSTEM = "141-10327-223.dmg.aea", CRYPTEX = "141-09773-235.dmg.aea",
            DEVICE_TREE = "Firmware/all_flash/DeviceTree.d27ap.im4p";
    static final long[] SIZES = {51588L, 2415919104L, 8388608000L};
    static final long[] WEIGHTS = {14_487_942_246L, 7_641_786_443L, 1_500_000_000L, 10_000_000L, 300_000_000L};
    static final int PANEL_WIDTH = 1170, PANEL_HEIGHT = 2532, PANEL_PORT = 27042;
    static final String GPU_SOCKET = "@dev.idroid.panel.gpu";
    private DeviceConfig() { }
}
JAVA
fi

javac --release 8 -Xlint:-options -cp "$JAR" -d "$O/classes" $(find app/src "$O/gen" -name '*.java')
"$BT/d8" --lib "$JAR" --min-api 26 --output "$PWD/$O/dex" $(find "$PWD/$O/classes" -name '*.class')
(cd "$O/dex" && zip -q -j ../base.apk classes.dex)
mkdir -p "$O/lib/arm64-v8a"
cp "$IKERNEL" "$O/lib/arm64-v8a/libikernel.so"

NDK="${ANDROID_NDK:-$SDK/ndk/29.0.14206865}"
CC="$NDK/toolchains/llvm/prebuilt/$(ls "$NDK/toolchains/llvm/prebuilt" | head -1)/bin/aarch64-linux-android29-clang"
# shellcheck disable=SC2086
"$CC" $EXTRA_CFLAGS -O2 -Wall -Wextra -shared -fPIC -o "$O/lib/arm64-v8a/libidroidpanel.so" app/jni/display.c \
  -landroid -lnativewindow -llog -ldl
# shellcheck disable=SC2086
"$CC" $EXTRA_CFLAGS -O2 -Wall -Wextra -fPIE -pie -o "$O/lib/arm64-v8a/libidroidrelay.so" tools/display-relay.c
(cd "$O" && zip -q base.apk lib/arm64-v8a/libikernel.so lib/arm64-v8a/libidroidpanel.so lib/arm64-v8a/libidroidrelay.so)

require_or_warn() {
  if [ "$REQUIRE_FULL" = 1 ]; then
    echo "build-apk.sh: ERROR (IDROID_REQUIRE_FULL=1): $1" >&2
    exit 1
  fi
  echo "build-apk.sh: $1"
}

if [ -f "$GPU_HOST_DIR/bin/gpu-host" ] && [ -d build/gpu/bundle/reims-graphics.bundle ]; then
  STRIP="$(dirname "$CC")/llvm-strip"
  "$STRIP" -o "$O/lib/arm64-v8a/libgpuhost.so" "$GPU_HOST_DIR/bin/gpu-host"
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu.so" "$GPU_HOST_DIR/lib/libreims_vgpu.so"
  "$STRIP" -o "$O/lib/arm64-v8a/libreims_vgpu_compile.so" "$GPU_HOST_DIR/bin/reims-vgpu-compile"
  mkdir -p "$O/assets/gpu"
  cp -R build/gpu/bundle/reims-graphics.bundle "$O/assets/gpu/"
  # The watch's (build-gpu.sh bundle), where it is built.
  if [ -d build/gpu/bundle-watch/reims-graphics.bundle ]; then
    mkdir -p "$O/assets/gpu-watch"
    cp -R build/gpu/bundle-watch/reims-graphics.bundle "$O/assets/gpu-watch/"
  fi
  (cd "$O" && zip -q -r base.apk lib/arm64-v8a/libgpuhost.so lib/arm64-v8a/libreims_vgpu.so \
    lib/arm64-v8a/libreims_vgpu_compile.so assets/gpu $([ -d "$O/assets/gpu-watch" ] && echo assets/gpu-watch))
  # Turnip and what loads it (scripts/build-gpu.sh driver), which the host takes where the
  # device's own driver is below the floor (app/src/.../Gpu.java), with their licenses.
  if [ -f build/gpu/driver/libvulkan_freedreno.so ]; then
    cp build/gpu/driver/*.so "$O/lib/arm64-v8a/"
    DRIVER_LIBS="$(cd build/gpu/driver && ls *.so | sed 's|^|lib/arm64-v8a/|')"
    (cd "$O" && zip -q base.apk $DRIVER_LIBS)
  else
    require_or_warn "no build/gpu/driver: no Turnip where the device's driver is below the floor"
  fi
else
  require_or_warn "no $GPU_HOST_DIR or build/gpu/bundle: the app will draw on the CPU"
fi

# fwprep carries the firmware-member table, so a stale build silently rejects a newly
# added target even when the APK's downloader fetched it correctly. Go's cache makes a
# no-change rebuild cheap; always tie the packaged binary to the current source.
if command -v go >/dev/null; then
  scripts/build-fwprep.sh android
fi
if [ -f build/android/fwprep ]; then
  cp build/android/fwprep "$O/lib/arm64-v8a/libfwprep.so"
  (cd "$O" && zip -q base.apk lib/arm64-v8a/libfwprep.so)
  if command -v go >/dev/null; then
    # The licenses of what it links, Go's and the modules' (the module cache writes a capital
    # as "!" and the small letter), for the settings' license page (SettingsActivity).
    MODS="$(go env GOMODCACHE)"
    mkdir -p "$O/assets"
    {
      echo "== Go $(go env GOVERSION)"; cat "$(go env GOROOT)/LICENSE"; echo
      go version -m build/android/fwprep | awk '$1 == "dep" { print $2, $3 }' | while read -r mod ver; do
        dir="$MODS/$(echo "$mod" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')@$ver"
        lic="$(ls "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/UNLICENSE* 2>/dev/null | head -1)"
        echo "== $mod $ver"
        if [ -n "$lic" ]; then cat "$lic"; else echo "(no license file: https://pkg.go.dev/$mod@$ver)"; fi
        echo
      done
    } > "$O/assets/NOTICES.txt"
    (cd "$O" && zip -q base.apk assets/NOTICES.txt)
  fi
else
  require_or_warn "no build/android/fwprep: the app cannot prepare a downloaded firmware"
fi
# The licenses of Turnip and libadrenotools, where the package carries them (above).
if [ -f "$O/lib/arm64-v8a/libvulkan_freedreno.so" ]; then
  mkdir -p "$O/assets"
  cat build/gpu/driver/LICENSES.txt >> "$O/assets/NOTICES.txt"
  (cd "$O" && zip -q base.apk assets/NOTICES.txt)
fi
if [ -f build/camera/ISP.mediacapture ]; then
  mkdir -p "$O/assets/camera"
  cp build/camera/ISP.mediacapture "$O/assets/camera/"
  (cd "$O" && zip -q base.apk assets/camera/ISP.mediacapture)
else
  echo "build-apk.sh: no build/camera/ISP.mediacapture: guest camera unavailable"
fi
# The licenses of Turnip and libadrenotools, where the package carries them (above).
if [ -f "$O/lib/arm64-v8a/libvulkan_freedreno.so" ]; then
  mkdir -p "$O/assets"
  cat build/gpu/driver/LICENSES.txt >> "$O/assets/NOTICES.txt"
  (cd "$O" && zip -q base.apk assets/NOTICES.txt)
fi
if [ -f build/camera/ISP.mediacapture ]; then
  mkdir -p "$O/assets/camera"
  cp build/camera/ISP.mediacapture "$O/assets/camera/"
  (cd "$O" && zip -q base.apk assets/camera/ISP.mediacapture)
else
  echo "build-apk.sh: no build/camera/ISP.mediacapture: guest camera unavailable"
fi
# The speaker's driver (scripts/build-audio.sh), which the app puts into the root at every boot
# (app/src/.../GuestFiles.java).
if [ -f build/guest-audio/iDroidAudio.driver/iDroidAudio ]; then
  mkdir -p "$O/assets/audio"
  cp -R build/guest-audio/iDroidAudio.driver "$O/assets/audio/"
  (cd "$O" && zip -q -r base.apk assets/audio)
else
  require_or_warn "no build/guest-audio: iOS will have no sound device"
fi
# GuestFiles installs the bundled daemons in /usr/libexec and registers their jobs.
mkdir -p "$O/assets/daemons"
for daemon in build/guest-installer/idroid-installd build/guest-dns/idroid-dns build/guest-sh/idroid-sh; do
  if [ -f "$daemon" ]; then
    cp "$daemon" "$O/assets/daemons/"
  else
    require_or_warn "no $daemon"
  fi
done
(cd "$O" && zip -q -r base.apk assets/daemons)

if [ ! -d build/guest-bootstrap/var/jb/Applications/Sileo.app ]; then
  scripts/prepare-bootstrap.py || true
fi
if [ -d build/guest-bootstrap/var/jb/Applications/Sileo.app ]; then
  mkdir -p "$O/assets/bootstrap/var"
  cp -R build/guest-bootstrap/var/jb "$O/assets/bootstrap/var/"
  (cd "$O" && zip -q -r base.apk assets/bootstrap)
else
  require_or_warn "no build/guest-bootstrap: Sileo and dpkg will not be preinstalled"
fi
# The app's own license, for the settings' license page.
mkdir -p "$O/assets" && cp LICENSE "$O/assets/LICENSE"
(cd "$O" && zip -q base.apk assets/LICENSE)

"$BT/zipalign" -f 4 "$O/base.apk" "$O/aligned.apk"
KS="${KEYSTORE:-app/debug.keystore}"
[ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias debug -keyalg RSA \
  -keysize 2048 -validity 10000 -dname "CN=iDroid debug" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android --out "$OUT_APK" "$O/aligned.apk"
if [ -n "$COPY_APK" ]; then
  cp "$OUT_APK" "$COPY_APK"
fi
ls -lh "$OUT_APK"
echo "build-apk.sh: $DEVICE version $VERSION_NAME ($VERSION_CODE)"
