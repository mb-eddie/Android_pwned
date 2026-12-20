#!/usr/bin/env bash
# Build a certificate-pinning-bypass variant of the Allsafe APK.
#
# The patch is smali-only so Android resources do not need to be recompiled:
#   * OkHttp CertificatePinner.check$okhttp() is made a no-op
#   * Platform.platformTrustManager() returns a trust-all X509TrustManager
#   * BasicCertificateChainCleaner.clean() returns the peer chain unchanged
#   * OkHttpClient.Builder defaults to an explicit HTTP proxy
#
# Usage:
#   ./patch_apk.sh [original.apk] [output.apk]
# Environment:
#   PROXY_HOST (default 192.168.240.1) - host IP reachable from the emulator
#   PROXY_PORT (default 8080)          - intercepting proxy port
#   WORK_DIR   (default /tmp/opencode/certpin-lab/patch-build)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ORIG_APK="${1:-/home/redkite/Androidpen/allsafe/allsafe.apk}"
OUT_APK="${2:-$SCRIPT_DIR/allsafe-patched-certpin-bypass.apk}"
PROXY_HOST="${PROXY_HOST:-192.168.240.1}"
PROXY_PORT="${PROXY_PORT:-8080}"
WORK_DIR="${WORK_DIR:-/tmp/opencode/certpin-lab/patch-build}"
DECODED="$WORK_DIR/decoded"
UNSIGNED="$WORK_DIR/allsafe-patched-unsigned.apk"
ALIGNED="$WORK_DIR/allsafe-patched-aligned.apk"
SIGNING_KEY="${SIGNING_KEY:-$HOME/.android/debug.keystore}"
BUILD_TOOLS="${ANDROID_BUILD_TOOLS:-/home/redkite/Android/Sdk/build-tools/34.0.0}"

mkdir -p "$WORK_DIR"
rm -rf "$DECODED"
rm -f "$UNSIGNED" "$ALIGNED" "$OUT_APK"

echo "[*] Decoding $ORIG_APK"
apktool d -f -o "$DECODED" "$ORIG_APK" > "$WORK_DIR/decode.log" 2>&1

echo "[*] Patching smali (proxy ${PROXY_HOST}:${PROXY_PORT})"
python3 "$SCRIPT_DIR/patch_smali.py" "$DECODED" \
    --proxy-host "$PROXY_HOST" --proxy-port "$PROXY_PORT"

echo "[*] Assembling patched classes4.dex"
smali assemble -a 33 -j "$(nproc)" -o "$WORK_DIR/classes4.dex" "$DECODED/smali_classes4"
echo "[*] Assembling patched classes7.dex"
smali assemble -a 33 -j "$(nproc)" -o "$WORK_DIR/classes7.dex" "$DECODED/smali_classes7"

echo "[*] Repackaging APK (dropping old signatures, replacing dex files)"
python3 - "$ORIG_APK" "$UNSIGNED" "$WORK_DIR/classes4.dex" "$WORK_DIR/classes7.dex" <<'PY'
import sys
import zipfile
from pathlib import Path

orig_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
dex_files = {
    "classes4.dex": Path(sys.argv[3]).read_bytes(),
    "classes7.dex": Path(sys.argv[4]).read_bytes(),
}
signature_suffixes = (".SF", ".RSA", ".DSA", ".EC")

with zipfile.ZipFile(orig_path) as zin, zipfile.ZipFile(out_path, "w") as zout:
    for item in zin.infolist():
        name = item.filename
        if name in dex_files:
            continue
        if name == "META-INF/MANIFEST.MF":
            continue
        if name.startswith("META-INF/") and name.upper().endswith(signature_suffixes):
            continue
        info = zipfile.ZipInfo(name, date_time=item.date_time)
        info.compress_type = item.compress_type
        info.external_attr = item.external_attr
        info.internal_attr = item.internal_attr
        info.create_system = item.create_system
        info.flag_bits = item.flag_bits
        zout.writestr(info, zin.read(name))

    for name, payload in dex_files.items():
        info = zipfile.ZipInfo(name, date_time=(1981, 1, 1, 1, 1, 2))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        zout.writestr(info, payload)

print(f"[+] Wrote {out_path} ({out_path.stat().st_size} bytes)")
PY

echo "[*] Aligning and signing"
"$BUILD_TOOLS/zipalign" -f -p 4 "$UNSIGNED" "$ALIGNED"
apksigner sign --ks "$SIGNING_KEY" \
    --ks-pass pass:android --key-pass pass:android \
    --ks-key-alias androiddebugkey --out "$OUT_APK" "$ALIGNED"
apksigner verify --verbose --print-certs "$OUT_APK"
echo "[+] Signed patched APK: $OUT_APK"
