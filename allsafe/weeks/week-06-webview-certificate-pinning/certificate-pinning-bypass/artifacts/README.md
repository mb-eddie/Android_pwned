# Artifacts — Certificate Pinning Bypass (AllSafe Challenge 10)

| File | Purpose |
|---|---|
| `patch_smali.py` | Applies the bypass patches to an apktool-decoded AllSafe tree: OkHttp pin check no-op, trust-all platform TrustManager, identity certificate-chain cleaner, and explicit HTTP proxy. |
| `patch_apk.sh` | End-to-end builder: decodes the original APK, runs `patch_smali.py`, assembles the modified smali with `smali`, repackages the APK without the old signature, zipaligns and signs with the Android debug key. |
| `mitm_addon.py` | mitmproxy addon that logs TLS SNI, request/response headers, status, body and SPKI details to a text log; used with `mitmdump -s mitm_addon.py`. |
| `screenshot_portal.py` | Captures the Waydroid window through the XDG desktop portal (used because `adb exec-out screencap` returns an empty file in this environment) and can crop the GNOME top panel. |
| `allsafe-patched-certpin-bypass.apk` | Signed repackaged APK installed on the Waydroid device for the lab run. SHA-256: `514bceabe063dfe57e6734e1221187af69829ef002b07000530627b7bb04bbff`. |

## Rebuild the patched APK

```bash
cd /home/redkite/Projects/Android_pwned/allsafe/weeks/week-06-webview-certificate-pinning/certificate-pinning-bypass/artifacts
PROXY_HOST=192.168.240.1 PROXY_PORT=8080 \
  ./patch_apk.sh \
  /home/redkite/Androidpen/allsafe/allsafe.apk \
  ./allsafe-patched-certpin-bypass.apk
```

Requirements: `apktool`, `smali`, Android build-tools (`zipalign`, `apksigner`), Python 3, and a debug keystore at `~/.android/debug.keystore` (default password `android`).

`patch_smali.py` only edits smali under the decoded tree; the APK resources and `AndroidManifest.xml` are left untouched, which avoids resource rebuild failures on this APK. Rebuilding produces a new signature/timestamp, so the resulting APK hash may differ from the checked-in build even though the patch is identical.

## Start the interception proxy

```bash
mkdir -p /tmp/opencode/certpin-lab
MITM_FLOW_LOG=/tmp/opencode/certpin-lab/mitm_flows.log \
  mitmdump --listen-host 0.0.0.0 --listen-port 8080 \
  -s ./mitm_addon.py -w /tmp/opencode/certpin-lab/mitm_flows.mitm
```

The default mitmproxy CA is generated at `~/.mitmproxy/mitmproxy-ca-cert.pem` on first start. The patched APK does not need to trust this CA file: the trust-all TrustManager patch accepts any certificate during the lab.

## Install and drive the app

```bash
adb uninstall infosecadventures.allsafe 2>/dev/null || true
adb install ./allsafe-patched-certpin-bypass.apk
adb shell am start -n infosecadventures.allsafe/.MainActivity

# Open navigation drawer and the Certificate Pinning challenge (1920x1051 screen)
adb shell input tap 40 68
adb shell input tap 150 828

# Trigger the challenge request and collect app + proxy evidence
adb logcat -c
adb shell input tap 960 523
adb logcat -d -s ALLSAFE
```

`mitm_addon.py` writes each flow to `$MITM_FLOW_LOG`; compare timestamps with the `ALLSAFE` logcat output and the `Successful connection over HTTPS!` snackbar screenshot.

`adb exec-out screencap` returned empty PNGs in this Waydroid setup; `screenshot_portal.py` captures via the XDG desktop portal instead (Python `dbus`, `gi`/GLib and Pillow) and can crop the 29 px host panel.
