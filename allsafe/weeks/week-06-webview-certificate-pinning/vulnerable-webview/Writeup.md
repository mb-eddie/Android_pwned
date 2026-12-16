# AllSafe — Vulnerable WebView (XSS-Based WebView Attacks)

**Security Assessment Report**

---

## 1. Executive Summary

Testing of the AllSafe vulnerable training application (Challenge 07 — "Vulnerable WebView") identified an insecurely configured `WebView` component that is vulnerable to arbitrary JavaScript execution and local file disclosure. The component (`VulnerableWebView.java`) enables JavaScript execution and file-system access on the embedded `WebView`, and routes user-supplied input to either `loadUrl()` or `loadData()` based on a permissive, scheme-agnostic validity check (`URLUtil.isValidUrl()`) that performs no allowlisting of safe schemes.

As a result, input containing an HTML/JavaScript payload is rendered and executed directly in the WebView context (classic XSS, confirmed via a JavaScript `alert()` dialog), and input using the `file://` scheme is loaded directly via `loadUrl()`, allowing disclosure of arbitrary readable local files on the device (confirmed via retrieval of `/etc/hosts`).

| Field | Value |
| --- | --- |
| **Finding** | Insecure WebView Configuration — XSS Execution & Local File Disclosure |
| **Component** | `infosecadventures.allsafe.challenges.VulnerableWebView` |
| **Severity** | Medium |
| **CVSS 3.1 Score** | 5.4 (Medium) |
| **CVSS 3.1 Vector** | `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` |
| **CWE** | CWE-79 (Improper Neutralization of Input During Web Page Generation), CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor) |
| **OWASP Mapping** | MASVS-PLATFORM-2 / MASTG-TEST-0018 (WebView security) |

*Note: the AllSafe platform itself labels this challenge "Easy"; the CVSS estimate above reflects the underlying vulnerability class in isolation, not the difficulty of discovering it within the training app.*

---

## 2. Technical Description

```java
WebView webView = (WebView) view.findViewById(R.id.webView);
webView.setWebViewClient(new WebViewClient());
WebSettings settings = webView.getSettings();
settings.setJavaScriptEnabled(true);
settings.setAllowFileAccess(true);
settings.setLoadWithOverviewMode(true);
settings.setSupportZoom(true);

// On execute button click:
if (URLUtil.isValidUrl(payload.getText().toString())) {
    webView.loadUrl(payload.getText().toString());
} else {
    webView.setWebChromeClient(new WebChromeClient());
    webView.loadData(payload.getText().toString(), "text/html", "UTF-8");
}
```

Two `WebSettings` establish the attack surface:

- `setJavaScriptEnabled(true)` — allows arbitrary script execution within any content the WebView renders.
- `setAllowFileAccess(true)` — permits the WebView to resolve and render `file://` URIs, exposing the local filesystem to anything loaded in it.

The branching logic then determines how attacker-supplied input is processed:

- `URLUtil.isValidUrl()` is used purely as a dispatch mechanism, not a security boundary. It returns `true` for numerous schemes (`http`, `https`, `file`, `javascript`, `data`, `about`, `content`), with no allowlist restricting it to safe/expected values.
- Input that is **not** recognized as any valid URL scheme falls to the `else` branch, where it is rendered as raw HTML/JS via `loadData()` — and critically, only this branch attaches a `WebChromeClient`, which is required for the WebView to surface native `alert()`/`confirm()`/`prompt()` dialogs.
- Input that **is** a recognized URL — including `file://` — is passed directly to `loadUrl()`, which, combined with `setAllowFileAccess(true)`, renders the target file's contents inside the WebView.

---

## 3. Root Cause Analysis

| Weakness | Present? | Detail |
| --- | --- | --- |
| JavaScript execution restricted to trusted content only | No | `setJavaScriptEnabled(true)` applies globally to anything the WebView loads, including raw user-supplied HTML |
| Local file access disabled | No | `setAllowFileAccess(true)` permits `file://` URI resolution with no scope restriction |
| Scheme allowlisting on user input | No | `URLUtil.isValidUrl()` accepts any recognized Android URI scheme, including `file:` and `javascript:` |
| Input sanitization before rendering | No | Raw user input is passed directly to `loadData()` with no encoding or neutralization |
| Separation of trusted vs. untrusted content paths | No | A single input field and a single dispatch function handle both legitimate use and arbitrary payload execution identically |

The design intent appears to have been "detect if this is a URL to navigate to, otherwise treat it as HTML to render" — but neither branch is actually safe: one executes arbitrary script with a dialog handler attached, and the other grants direct local file read access with no scheme restriction.

---

## 4. Proof of Concept

### 4.1 Environment

- Target: AllSafe (vulnerable training app), Challenge 07 — Vulnerable WebView
- Emulation: Waydroid (Android container on Linux)
- No decompilation was required to exploit the vulnerability (per the challenge's own constraint); source was reviewed separately for root-cause confirmation only.

### 4.2 Task 1 — Triggering a JavaScript Alert Dialog

**Payload:**

```html
<script>alert(document.domain)</script>
```

This string fails `URLUtil.isValidUrl()` (no recognized scheme), so execution falls to the `loadData()` branch. There, `setWebChromeClient(new WebChromeClient())` is attached immediately before rendering, which is what allows the subsequent `alert()` call to surface as a native dialog.

**Result:** a JavaScript alert dialog titled "JavaScript" rendered on top of the WebView, confirming arbitrary script execution within the app's WebView context.

### 4.3 Task 2 — Local File Disclosure

**Payload:**

```
file:///etc/hosts
```

This string is recognized by `URLUtil.isValidUrl()` as a valid `file:` scheme URL, so it is passed directly to `webView.loadUrl()`. Because `setAllowFileAccess(true)` is set, the WebView resolves and renders the file's contents directly.

**Result:** the WebView rendered the contents of `/etc/hosts`:

```
127.0.0.1       localhost
::1             ip6-localhost
```

confirming arbitrary local file read access is possible through this input field, limited only by the OS's own file permissions on the device.

### 4.4 Evidence

- Screenshot capture of the "JavaScript" native alert dialog following submission of the `<script>` payload.
- Screenshot capture of the rendered `/etc/hosts` contents following submission of the `file://` payload.

Both were reproduced directly through the app's normal UI flow, with no device rooting, no API-level bypass, and no modification to the APK.

---

## 5. Impact Analysis

- **Confidentiality (High):** Any input capable of reaching this code path can read arbitrary world-readable files on the device filesystem, and execute arbitrary JavaScript with the privileges of the WebView's rendering context, which could be used to pivot toward reading additional accessible files, probing the local network via `fetch()`/`XMLHttpRequest`, or interacting with any JavaScript-exposed interfaces (`addJavascriptInterface`) if present elsewhere in the app.
- **Integrity:** Not directly affected by this specific finding; no write primitive was demonstrated.
- **Availability:** Not affected.
- **Attack prerequisites:** In this challenge, the payload is entered directly by the user into a local input field, so the demonstrated path requires local, authenticated interaction with the device. In a real-world equivalent, the practical risk scales with how this payload field could be reached by an external, untrusted source — for example, if an exported `Activity`/deep link pre-fills this field from an `Intent` extra, or content is pasted from a shared link or clipboard originating from another app. Any such path would convert this from a local misconfiguration into a remotely triggerable XSS/local-file-disclosure chain.
- **Realistic scenario:** An app that reuses this same insecure WebView configuration for displaying any externally-influenced content (a shared URL, a deep-linked parameter, a notification payload) would expose the same JavaScript execution and file-disclosure primitives to a remote attacker without requiring any local device access.

---

## 6. Remediation

1. **Disable JavaScript unless strictly required**, and if required, scope it only to trusted, first-party content — never to arbitrary or externally-influenced input.
2. **Disable file access** (`setAllowFileAccess(false)`) unless the WebView has a specific, narrow need to load local assets, and if it does, restrict it to a known, bundled asset path rather than arbitrary device paths.
3. **Never use scheme detection as a security boundary.** Replace `URLUtil.isValidUrl()`-based dispatch with an explicit allowlist (e.g., only `https://` to a known, pinned domain) for anything that reaches `loadUrl()`.
4. **Never render raw, unsanitized user input via `loadData()`.** If displaying user-supplied text is required, HTML-encode it and avoid interpreting it as executable markup.
5. **Apply `WebViewAssetLoader` or a local `file://` allowlist** if local file access is genuinely needed, rather than enabling blanket filesystem access via `setAllowFileAccess(true)`.
6. **Disable `setAllowFileAccessFromFileURLs` and `setAllowUniversalAccessFromFileURLs`** explicitly (both default to `false` on modern API levels, but should be verified and pinned) to prevent `file://`-loaded content from making cross-origin requests to other local files or remote origins.

---

## 7. References

- CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-Site Scripting)
- CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
- OWASP MASTG-TEST-0018 — Testing WebView Security
- OWASP MASVS-PLATFORM-2 — App uses WebViews securely
- Android Developer Documentation — WebView: `setJavaScriptEnabled`, `setAllowFileAccess`, and related security considerations
