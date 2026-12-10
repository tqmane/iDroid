#!/bin/sh
# Builds the Android app (app/) into build/apk/idroid.apk (IDROID_DEVICE=iphone, default) or
# build/apk-ipad/idroid-ipad.apk (IDROID_DEVICE=ipad) with the SDK's command line tools (no Gradle).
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
  *)
    echo "build-apk.sh: unknown IDROID_DEVICE '$DEVICE' (expected iphone or ipad)" >&2
    exit 2
    ;;
esac

[ -f "$IKERNEL" ] || { echo "build-apk.sh: missing $IKERNEL (run IDROID_DEVICE=$DEVICE scripts/build.sh)" >&2; exit 1; }

rm -rf "$O" && mkdir -p "$O/classes" "$O/dex" "$O/gen/dev/idroid/panel"
"$BT/aapt2" compile --dir app/res -o "$O/res.zip"

if [ "$DEVICE" = ipad ]; then
  mkdir -p "$O/ipad-res/values" "$O/ipad-res/values-zh" "$O/ipad-res/values-ja"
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
</resources>
XML
  "$BT/aapt2" compile --dir "$O/ipad-res" -o "$O/ipad-res.zip"
  "$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest app/AndroidManifest.xml \
    --rename-manifest-package dev.idroid.panel.ipad --custom-package dev.idroid.panel \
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
else
  "$BT/aapt2" link --debug-mode -o "$O/base.apk" -I "$JAR" --manifest app/AndroidManifest.xml --java "$O/gen" \
    "$O/res.zip"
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
  (cd "$O" && zip -q -r base.apk lib/arm64-v8a/libgpuhost.so lib/arm64-v8a/libreims_vgpu.so \
    lib/arm64-v8a/libreims_vgpu_compile.so assets/gpu)
else
  require_or_warn "no $GPU_HOST_DIR or build/gpu/bundle: the app will draw on the CPU"
fi

if [ ! -f build/android/fwprep ] && command -v go >/dev/null; then
  scripts/build-fwprep.sh android
fi
if [ -f build/android/fwprep ]; then
  cp build/android/fwprep "$O/lib/arm64-v8a/libfwprep.so"
  (cd "$O" && zip -q base.apk lib/arm64-v8a/libfwprep.so)
else
  require_or_warn "no build/android/fwprep: the app cannot prepare a downloaded firmware"
fi

if [ -f build/guest-audio/iDroidAudio.driver/iDroidAudio ]; then
  mkdir -p "$O/assets/audio"
  cp -R build/guest-audio/iDroidAudio.driver "$O/assets/audio/"
  (cd "$O" && zip -q -r base.apk assets/audio)
else
  require_or_warn "no build/guest-audio: iOS will have no sound device"
fi

if [ -f build/guest-installer/idroid-installd ]; then
  mkdir -p "$O/assets/installer"
  cp build/guest-installer/idroid-installd "$O/assets/installer/"
  (cd "$O" && zip -q -r base.apk assets/installer)
else
  require_or_warn "no build/guest-installer: IPA files cannot be installed"
fi

if [ -d build/guest-irisin/var/jb/Applications/irisin.app ]; then
  mkdir -p "$O/assets/irisin/var"
  cp -R build/guest-irisin/var/jb "$O/assets/irisin/var/"
  (cd "$O" && zip -q -r base.apk assets/irisin)
else
  require_or_warn "no build/guest-irisin: Irisin will not be preinstalled"
fi

"$BT/zipalign" -f 4 "$O/base.apk" "$O/aligned.apk"
KS="${KEYSTORE:-app/debug.keystore}"
[ -f "$KS" ] || keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias debug -keyalg RSA \
  -keysize 2048 -validity 10000 -dname "CN=iDroid debug" >/dev/null 2>&1
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android --out "$OUT_APK" "$O/aligned.apk"
if [ -n "$COPY_APK" ]; then
  cp "$OUT_APK" "$COPY_APK"
fi
ls -lh "$OUT_APK"
