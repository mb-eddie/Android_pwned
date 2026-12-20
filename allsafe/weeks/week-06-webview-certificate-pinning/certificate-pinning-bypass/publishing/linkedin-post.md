# LinkedIn Post — Week 06 Certificate Pinning Bypass

<!--
Copy the post below into LinkedIn. Suggested attachment:
evidence/2.successful_connection_snackbar.png (challenge screen with the
"Successful connection over HTTPS!" snackbar).
-->

🔓 Week 06 of #Android_pwned: I bypassed OkHttp certificate pinning in AllSafe without root and without a Frida server.

The app’s “hard” Challenge 10 looked solid at first: HTTPS, OkHttp 4.9.0, a CertificatePinner, and an invalid placeholder pin used to “extract” the real pins from the failure message before the real request.

The flaw? The pins were learned at runtime from an exception message, and the APK was debuggable, debug-signed, and had no integrity checks.

What I did:
• Decompiled with jadx/apktool and traced CertificatePinning into OkHttp’s CertificatePinner.
• Patched five smali points: pin check → no-op, platform TrustManager → trust-all, chain cleaner → identity, and a default proxy in OkHttpClient.Builder.
• Reassembled the dex, re-signed with a debug key, and installed over ADB.
• Intercepted GET https://httpbin.io/json with mitmproxy and read the 200 OK JSON in plaintext.

Impact: anyone who can repackage or instrument the client can remove client-side pinning. In a production app, that exposes tokens, PII, and API data the app assumed were protected against MITM. Pinning is defense-in-depth — not a substitute for tamper resistance and server-side attestation.

The fix: static SPKI pins (leaf + backup) in NSC/CertificatePinner, fail closed on mismatch, no pin material in logs, release builds that are not debuggable, and server-side integrity checks.

Full write-up, patch scripts, and evidence:
https://github.com/mb-eddie/Android_pwned/tree/main/allsafe/weeks/week-06-webview-certificate-pinning

How do you handle pinning in apps that must also support corporate proxies? 👇

#AndroidSecurity #MobileSecurity #AppSec #PenTesting #OWASP #MASVS #mitmproxy #ReverseEngineering
