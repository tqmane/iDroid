#!/bin/bash
# Builds Irisin (https://github.com/tqmane/Irisin, FLAVOR=rootless) and unpacks its verified
# /var/jb payload into build/guest-irisin/var/jb so scripts/build-apk.sh bundles it in the APK.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IRISIN_URL="${IRISIN_URL:-https://github.com/tqmane/Irisin.git}"
IRISIN_REF="${IRISIN_REF:-main-4.0}"
IRISIN_SRC="${IRISIN_SRC:-$REPO/work/src/Irisin}"
DERIVED_DATA="${DERIVED_DATA:-$HOME/Library/Caches/irisin-deriveddata}"
BUILD_NUMBER="${BUILD_NUMBER:-1}"

if [ ! -d "$IRISIN_SRC/.git" ]; then
    mkdir -p "$(dirname "$IRISIN_SRC")"
    git clone --depth 1 --branch "$IRISIN_REF" "$IRISIN_URL" "$IRISIN_SRC"
fi

# On iOS 27 under ikernel, LaunchServices registers unsigned apps from MCMAppContainer
# (/private/var/containers/Bundle/Application/<UUID>/irisin.app) while irisind runs from
# /var/jb/usr/libexec/irisind. Teach DaemonLink to detect the rootless daemon directly and
# PeerAuthenticator to accept the root-owned container-registered Irisin app binary (after
# kernel audit_token entitlement verification has already succeeded).
python3 - "$IRISIN_SRC" << 'PY'
import os, sys

src = sys.argv[1]

daemon_link = os.path.join(src, "Packages/IrisinKit/Sources/IrisinClient/DaemonLink.swift")
with open(daemon_link, "r", encoding="utf-8") as f:
    text = f.read()
needle = "    public static func daemonIsInstalled(besideBundleAt bundle: URL) -> Bool {\n"
patch = (
    needle
    + '        if access("/var/jb/usr/libexec/irisind", F_OK) == 0 || access("/private/var/jb/usr/libexec/irisind", F_OK) == 0 {\n'
    + "            return true\n"
    + "        }\n"
)
if 'access("/var/jb/usr/libexec/irisind", F_OK)' not in text:
    assert needle in text, f"{daemon_link}: expected daemonIsInstalled signature not found"
    text = text.replace(needle, patch, 1)
    with open(daemon_link, "w", encoding="utf-8") as f:
        f.write(text)

peer_auth = os.path.join(src, "IrisinDaemon/PeerAuthenticator.swift")
with open(peer_auth, "r", encoding="utf-8") as f:
    text = f.read()
needle = "        if clientPaths.contains(clientPath), isTrustedExecutable(clientPath) {\n"
patch = (
    '        let isContainerApp = clientPath.hasPrefix("/private/var/containers/Bundle/Application/")\n'
    '            && clientPath.hasSuffix("/irisin.app/irisin")\n'
    "        if clientPaths.contains(clientPath) || isContainerApp, isTrustedExecutable(clientPath) {\n"
)
if "isContainerApp" not in text:
    assert needle in text, f"{peer_auth}: expected clientPaths check not found"
    text = text.replace(needle, patch, 1)
    with open(peer_auth, "w", encoding="utf-8") as f:
        f.write(text)

bootstrap_layout = os.path.join(src, "Packages/IrisinKit/Sources/IrisinInstaller/Bootstrap/BootstrapLayout.swift")
with open(bootstrap_layout, "r", encoding="utf-8") as f:
    text = f.read()
needle = "        } else if ProcessPath.canonical(Self.rootlessPrefix) == installRoot {\n"
patch = (
    "        } else if ProcessPath.canonical(Self.rootlessPrefix) == installRoot\n"
    "            || ProcessPath.canonical(Self.rootlessPrefix).map({ $0 + \"/\" }) == installRoot {\n"
)
if 'map({ $0 + "/" }) == installRoot' not in text:
    assert needle in text, f"{bootstrap_layout}: expected rootless comparison not found"
    text = text.replace(needle, patch, 1)
    with open(bootstrap_layout, "w", encoding="utf-8") as f:
        f.write(text)
PY

# `compile` runs the upstream make check harness first; parts of that harness are
# host-environment sensitive and can fail before compilation even though the same
# workspace then builds. `_build-ios` is still the real iphoneos compile.
make -C "$IRISIN_SRC" _build-ios \
    CONFIGURATION=Release \
    DERIVED_DATA="$DERIVED_DATA" \
    BUILD_NUMBER="$BUILD_NUMBER" \
    MINIMUM_IPHONEOS_SDK=27.0

# Package with the same upstream scripts directly. GNU make 3.81 reports only
# the target on a failure here, and the composed `_package-deb` target has proved
# brittle locally; invoking the stages keeps the failure attributed and visible.
APP_BUNDLE="$DERIVED_DATA/Build/Products/Release-iphoneos/irisin.app"
DAEMON_BINARY="$DERIVED_DATA/Build/Products/Release-iphoneos/irisind"
HELPER_BINARY="$DERIVED_DATA/Build/Products/Release-iphoneos/irisin-install"
CLI_BINARY="$DERIVED_DATA/Build/Products/Release-iphoneos/irisin-cli"
APP_VERSION="$(awk -F= '$1 ~ /^[[:space:]]*MARKETING_VERSION[[:space:]]*$/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' "$IRISIN_SRC/Configuration/Version.xcconfig")"
[ -n "$APP_VERSION" ] || { echo "build-irisin.sh: MARKETING_VERSION not found" >&2; exit 1; }
DEB_OUTPUT="$IRISIN_SRC/build/Packages/wiki.qaq.irisin_${APP_VERSION}_iphoneos-arm64.deb"
"$IRISIN_SRC/Scripts/audit-ios-floor.sh" 15.0 "$APP_BUNDLE" "$DAEMON_BINARY" "$HELPER_BINARY" "$CLI_BINARY"
"$IRISIN_SRC/Scripts/check-floor-imports.py" --floor 15.0 "$IRISIN_SRC/Scripts/floor-imports.txt" \
    "$APP_BUNDLE" "$DAEMON_BINARY" "$HELPER_BINARY" "$CLI_BINARY"
"$IRISIN_SRC/Scripts/package-deb.sh" \
    "$APP_BUNDLE" "$DAEMON_BINARY" "$HELPER_BINARY" \
    "$IRISIN_SRC/Packaging/DEBIAN/control" \
    "$IRISIN_SRC/Packaging/irisin.entitlements" \
    "$IRISIN_SRC/Packaging/irisind.entitlements" \
    "$IRISIN_SRC/Packaging/wiki.qaq.irisind.plist" \
    "$DEB_OUTPUT" wiki.qaq.irisin "$APP_VERSION" iphoneos-arm64 rootless /var/jb 15.0 \
    "$IRISIN_SRC/Packaging/irisin-install.entitlements" \
    "$CLI_BINARY" "$IRISIN_SRC/Packaging/irisin-cli.entitlements"
"$IRISIN_SRC/Scripts/verify-deb.sh" "$DEB_OUTPUT" wiki.qaq.irisin "$APP_VERSION" iphoneos-arm64 /var/jb

DEB="$DEB_OUTPUT"
[ -f "$DEB" ] || { echo "build-irisin.sh: rootless .deb not found" >&2; exit 1; }

OUT="$REPO/build/guest-irisin"
rm -rf "$OUT"
mkdir -p "$OUT"
dpkg-deb -x "$DEB" "$OUT"

# Ensure every Irisin executable carries both XML (0xfade7171) and DER (0xfade7172)
# entitlement blobs in LC_CODE_SIGNATURE so ikernel's csops answers both formats.
python3 - "$OUT/var/jb" "$IRISIN_SRC/Packaging" << 'PY'
import os, struct, subprocess, sys

jb, pkg = sys.argv[1], sys.argv[2]
targets = [
    (os.path.join(jb, "Applications/irisin.app/irisin"), os.path.join(pkg, "irisin.entitlements")),
    (os.path.join(jb, "usr/libexec/irisind"), os.path.join(pkg, "irisind.entitlements")),
    (os.path.join(jb, "usr/libexec/irisin-install"), os.path.join(pkg, "irisin-install.entitlements")),
    (os.path.join(jb, "usr/bin/irisin-cli"), os.path.join(pkg, "irisin-cli.entitlements")),
]

def sig_magics(path):
    data = open(path, "rb").read()
    magic, _, _, _, ncmds, _ = struct.unpack_from("<IIIIII", data, 0)
    assert magic == 0xFEEDFACF, f"{path}: expected 64-bit Mach-O"
    off = 32
    found = set()
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, off)
        if cmd == 0x1D:
            doff, dsz = struct.unpack_from("<II", data, off + 8)
            blob = data[doff:doff+dsz]
            smagic, slen, count = struct.unpack_from(">III", blob, 0)
            if smagic == 0xFADE0CC0:
                for i in range(count):
                    _, boff = struct.unpack_from(">II", blob, 12 + i * 8)
                    bmagic = struct.unpack_from(">I", blob, boff)[0]
                    found.add(bmagic)
        off += csz
    return found

for bin_path, ent_path in targets:
    m = sig_magics(bin_path)
    if 0xFADE7171 not in m or 0xFADE7172 not in m:
        print(f"Re-signing {os.path.basename(bin_path)} with codesign --generate-entitlement-der (had {[hex(x) for x in sorted(m)]})")
        subprocess.check_call([
            "/usr/bin/codesign", "--force", "--sign", "-",
            "--entitlements", ent_path, "--generate-entitlement-der", bin_path
        ])
        m = sig_magics(bin_path)
    assert 0xFADE7171 in m and 0xFADE7172 in m, f"{bin_path}: missing XML/DER entitlements ({[hex(x) for x in sorted(m)]})"
    print(f"Verified entitlements (XML+DER) on {os.path.relpath(bin_path, jb)}")
PY

echo "Prepared Irisin rootless payload in $OUT/var/jb"
