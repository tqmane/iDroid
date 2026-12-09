#!/bin/bash
# Extracts the private IOGPU framework image from Apple's CDN IPSW (24B156) into
# build/gpu/bundle/fw-image/IOGPU so scripts/build-gpu.sh bundle can stubify IOGPU.tbd
# without downloading the full 11.4 GB IPSW.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$REPO/build/gpu/bundle/fw-image"
if [ -s "$OUT/IOGPU" ]; then
    echo "extract-iogpu.sh: $OUT/IOGPU already exists ($(wc -c < "$OUT/IOGPU") bytes)"
    exit 0
fi

command -v ipsw >/dev/null || { echo "extract-iogpu.sh: ipsw is required (brew install blacktop/tap/ipsw)" >&2; exit 1; }
if [ ! -x "$REPO/build/host/fwprep" ]; then
    "$REPO/scripts/build-fwprep.sh" host
fi

IPSW_URL="https://updates.cdn-apple.com/2026FallFCS/c88fcdd7-5c0b-4f57-81f3-42fc081327fc/iPhone14,7_27.2.1_24B156_Restore.ipsw"
IPSW_SIZE="11435790353"
CRYPTEX_MEMBER="141-09773-235.dmg.aea"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/idroid-iogpu.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

RANGE="$(python3 - "$IPSW_URL" "$IPSW_SIZE" "$CRYPTEX_MEMBER" << 'PY'
import sys, urllib.request, struct

url, size, target = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ua = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

def get_range(start, length):
    req = urllib.request.Request(url, headers={"User-Agent": ua, "Range": f"bytes={start}-{start+length-1}"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()

tail = get_range(size - 131072, 131072)
eocd = tail.rfind(b"PK\x05\x06")
loc = tail.rfind(b"PK\x06\x07", 0, eocd)
_, z64_off, _ = struct.unpack_from("<IQI", tail, loc + 4)
z64 = get_range(z64_off, 56)
_, _, _, _, _, _, _, entries, cd_size, cd_off = struct.unpack_from("<4sQHHIIQQQQ", z64, 0)
cd = get_range(cd_off, cd_size)
pos = 0
while pos < len(cd) and cd[pos:pos+4] == b"PK\x01\x02":
    (_, _, _, gp, method, _, _, crc, csize, usize, nlen, elen, clen, _, _, _, lhoff) = struct.unpack_from("<4sHHHHHHIIIHHHHHII", cd, pos)
    name = cd[pos+46:pos+46+nlen].decode("utf-8", "replace")
    extra = cd[pos+46+nlen:pos+46+nlen+elen]
    pos += 46 + nlen + elen + clen
    ep = 0
    while ep + 4 <= len(extra):
        eid, esz = struct.unpack_from("<HH", extra, ep)
        ed = extra[ep+4:ep+4+esz]
        ep += 4 + esz
        if eid == 1:
            idx = 0
            if usize == 0xFFFFFFFF: usize = struct.unpack_from("<Q", ed, idx)[0]; idx += 8
            if csize == 0xFFFFFFFF: csize = struct.unpack_from("<Q", ed, idx)[0]; idx += 8
            if lhoff == 0xFFFFFFFF: lhoff = struct.unpack_from("<Q", ed, idx)[0]; idx += 8
    if name == target:
        assert method == 0, f"expected stored member, got method {method}"
        lh = get_range(lhoff, 30)
        _, _, _, _, _, _, _, _, _, fnlen, exlen = struct.unpack_from("<4sHHHHHIIIHH", lh, 0)
        start = lhoff + 30 + fnlen + exlen
        print(f"{start}-{start + csize - 1}")
        sys.exit(0)
raise SystemExit(f"member {target} not found")
PY
)"

echo "Downloading OS Cryptex ($CRYPTEX_MEMBER, bytes $RANGE) from Apple CDN..."
curl -fSL --retry 5 --retry-delay 3 -r "$RANGE" -o "$WORK/$CRYPTEX_MEMBER" "$IPSW_URL"

echo "Extracting dyld shared cache from $CRYPTEX_MEMBER..."
mkdir -p "$WORK/dyld"
"$REPO/build/host/fwprep" extract "$WORK/$CRYPTEX_MEMBER" "$WORK/dyld" System/Library/Caches/com.apple.dyld >/dev/null
rm -f "$WORK/$CRYPTEX_MEMBER" "$WORK/$CRYPTEX_MEMBER.key"

echo "Extracting IOGPU Mach-O image with ipsw..."
mkdir -p "$OUT"
ipsw dyld extract "$WORK/dyld/dyld_shared_cache_arm64e" IOGPU -o "$OUT"
if [ ! -s "$OUT/IOGPU" ]; then
    FOUND="$(find "$OUT" -type f -name IOGPU | head -1)"
    if [ -n "$FOUND" ] && [ "$FOUND" != "$OUT/IOGPU" ]; then
        mv "$FOUND" "$OUT/IOGPU"
    fi
fi
[ -s "$OUT/IOGPU" ] || { echo "extract-iogpu.sh: ipsw did not produce $OUT/IOGPU" >&2; exit 1; }
ls -lh "$OUT/IOGPU"
