# Root Detection Bypass — RootBeer Library Hook

| | |
|---|---|
| **App** | Allsafe v1.0 (infosecadventures.allsafe) |
| **Week** | 04 / Day 07 |
| **Category** | Anti-Reverse Engineering / Insecure Local Authentication |
| **MASVS** | MASVS-RESILIENCE-1 |
| **MASTG** | MASTG-TEST-0045 |
| **Severity** | 🔴 Critical — complete bypass of runtime integrity check via dynamic instrumentation |
| **Android / device** | Android 11 (Waydroid on Kali Linux), root via waydroid shell |
| **Tool versions** | jadx-gui 1.5.x, frida 17.27.6, frida-tools 14.13.2, adb (Platform Tools) |

---

## 1. Summary

The Allsafe Root Detection challenge delegates all root detection logic to a single call — `new RootBeer(context).isRooted()` — from the RootBeer open-source library. While RootBeer performs 13+ individual checks internally, the app's reliance on a single boolean return value makes it trivially bypassable with a one-line Frida hook. A full bypass hooking all individual RootBeer methods was also achieved after enumerating the actual method signatures at runtime — a necessary step due to method naming mismatches between documentation and the compiled library version.

---

## 2. Background

Root detection is an anti-tampering control used by security-sensitive Android applications — banking apps, payment processors, enterprise MDM clients — to refuse operation on rooted or compromised devices. The logic is: if the device is rooted, an attacker may have elevated privileges, Frida may be installed, or system files may have been modified. Therefore, refuse to run.

The fundamental problem with client-side root detection is the same as all client-side controls: **the attacker controls the environment**. Frida can intercept any method call and override its return value. No matter how many individual checks a library performs, if the final result is a boolean returned to app code, that boolean can be forced to `false`.

RootBeer is a widely used Android root detection library. Its `isRooted()` method chains multiple detection techniques: su binary checks, build tag inspection, dangerous prop analysis, Magisk detection, package scanning, and native library checks. Each is individually bypassable. The chain as a whole is bypassable with a single hook on the entry point.

---

## 3. Recon

**Challenge:** Challenge 16 — Bypass Root Check [HARD]

**Mission briefing:** *"This challenge detects if the device is rooted. Several different methods are implemented to make the detection stronger. Use Frida to bypass all the root detection methods and get the flag."*

Navigating to the challenge and tapping [CHECK ROOT] without any bypass active immediately returns: **"Sorry, your device is rooted!"** — confirming the detection is working correctly on Waydroid.

**Relevant component:** `infosecadventures.allsafe.challenges.RootDetection` (Fragment)

No network calls, no exported components, no special permissions. The entire detection surface is the [CHECK ROOT] button handler calling into the RootBeer library.

**ADB connection:**
```bash
waydroid status
# Session: RUNNING | IP: 192.168.240.112

adb connect 192.168.240.112:5555
# connected to 192.168.240.112:5555
```

---

## 4. Static Analysis

**Decompile the APK:**
```bash
jadx-gui allsafe.apk
# Navigate: infosecadventures → allsafe → challenges → RootDetection
```

### 4.1 The Detection Logic

```java
// RootDetection.kt (decompiled) — button click handler
public static final void onCreateView$lambda$0(RootDetection this$0, View it) {
    if (new RootBeer(this$0.getContext()).isRooted()) {
        // ← entire detection delegated to one library call
        snackUtil.simpleMessage(fragmentActivity, "Sorry, your device is rooted!");
        return;
    }
    snackUtil.simpleMessage(fragmentActivity, "Congrats, root is not detected!");
}
```

**Key observation:** The app itself contains zero detection logic. Everything is inside `com.scottyab.rootbeer.RootBeer.isRooted()`. This gives us two attack surfaces:

- Hook `isRooted()` directly — one line, instant bypass
- Hook all individual methods inside RootBeer — comprehensive bypass demonstrating each check

### 4.2 RootBeer Internals — What `isRooted()` Checks

From the RootBeer source, `isRooted()` chains the following checks:

| Method | What it detects |
|---|---|
| `detectTestKeys()` | `ro.build.tags = test-keys` (custom ROM indicator) |
| `checkForBusyBoxBinary()` | BusyBox binary presence |
| `checkForSuBinary()` | `su` binary in common paths |
| `checkSuExists()` | `su` via `which su` command execution |
| `checkForDangerousProps()` | `ro.debuggable=1`, `ro.secure=0` |
| `checkForRWPaths()` | `/system`, `/data` mounted read-write |
| `checkForRootNative()` | Native library check for root indicators |
| `checkForMagiskBinary()` | Magisk manager binary |
| `checkForNativeLibraryReadAccess()` | `/proc/self/maps` read access |
| `detectRootManagementApps()` | SuperSU, Magisk Manager packages |
| `detectPotentiallyDangerousApps()` | Root-enabling app packages |
| `detectRootCloakingApps()` | Root hiding apps (RootCloak etc.) |
| `checkForBinary(String)` | Arbitrary binary path check |

---

## 5. Dynamic Analysis

### 5.1 Frida Setup

**Frida-server startup — the stale session problem:**

Starting the session, frida-server failed to start:
```
:/data/local/tmp # ./frida-server
Unable to start: Error binding to address 127.0.0.1:27042: Address already in use
```

The previous week's frida-server instance was still running. Fix:
```bash
# In waydroid shell
pkill frida-server
./frida-server &
# [1] <PID>
```

**Verify connection:**
```bash
frida-ps -U | grep -i allsafe
# 1660  Allsafe
```

### 5.2 Method Enumeration

Before writing the full bypass script, we enumerated the actual methods available in this compiled version of RootBeer — a critical step, as method names in documentation and third-party library write-ups frequently differ from the compiled version:

```javascript
// rootbeer_enum.js
Java.perform(function () {
    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
    RootBeer.class.getDeclaredMethods().forEach(function (method) {
        console.log("[+] " + method.getName() + " → " + method.toString());
    });
});
```

```bash
frida -U -n "Allsafe" -l rootbeer_enum.js
```

**Enumerated methods (verified):**
```
[+] canLoadNativeLibrary
[+] checkForBinary (java.lang.String)
[+] checkForBusyBoxBinary
[+] checkForDangerousProps
[+] checkForMagiskBinary
[+] checkForNativeLibraryReadAccess
[+] checkForRWPaths
[+] checkForRootNative
[+] checkForSuBinary
[+] checkSuExists
[+] detectPotentiallyDangerousApps          ← overloaded (2 signatures)
[+] detectPotentiallyDangerousApps (String[])
[+] detectRootCloakingApps                  ← overloaded (2 signatures)
[+] detectRootCloakingApps (String[])
[+] detectRootManagementApps                ← overloaded (2 signatures)
[+] detectRootManagementApps (String[])
[+] detectTestKeys
[+] isRooted
[+] isRootedWithBusyBoxCheck
[+] isRootedWithoutBusyBoxCheck
[+] setLogging (boolean)
```

**Two mismatches found vs. assumed names:**
- `checkForRootCloaking` → actual name: `detectRootCloakingApps`
- `checkForRWSystem` → actual name: `checkForRWPaths`

These caused `TypeError: cannot set property 'implementation' of undefined` on the initial full bypass attempt. Enumeration resolved both.

---

## 6. Exploitation

### Attack Path 1 — Single Hook on `isRooted()` (Minimal Bypass)

```javascript
// root_bypass.js
Java.perform(function () {

    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");

    RootBeer.isRooted.implementation = function () {
        console.log("[*] RootBeer.isRooted() called — returning false");
        return false;
    };

    console.log("[*] RootBeer hook armed — tap [CHECK ROOT]");
});
```

```bash
frida -U -n "Allsafe" -l root_bypass.js
```

**Console output on [CHECK ROOT]:**
```
[*] RootBeer hook armed — tap [CHECK ROOT]
[WayDroid x86 64 Device::Allsafe ]-> [*] RootBeer.isRooted() called — returning false
[*] RootBeer.isRooted() called — returning false
[*] RootBeer.isRooted() called — returning false
```

**Result: "Congrats, root is not detected!"** ✅

### Attack Path 2 — Full Individual Method Bypass

Hooks every RootBeer detection method independently — simulates what a comprehensive bypass must do when an app calls individual checks directly rather than `isRooted()`:

```javascript
// root_bypass_full.js
Java.perform(function () {

    var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");

    RootBeer.isRooted.implementation = function () {
        console.log("[*] isRooted() → false");
        return false;
    };

    RootBeer.isRootedWithBusyBoxCheck.implementation = function () {
        console.log("[*] isRootedWithBusyBoxCheck() → false");
        return false;
    };

    RootBeer.isRootedWithoutBusyBoxCheck.implementation = function () {
        console.log("[*] isRootedWithoutBusyBoxCheck() → false");
        return false;
    };

    RootBeer.detectTestKeys.implementation = function () {
        console.log("[*] detectTestKeys() → false");
        return false;
    };

    RootBeer.checkForBusyBoxBinary.implementation = function () {
        console.log("[*] checkForBusyBoxBinary() → false");
        return false;
    };

    RootBeer.checkForSuBinary.implementation = function () {
        console.log("[*] checkForSuBinary() → false");
        return false;
    };

    RootBeer.checkSuExists.implementation = function () {
        console.log("[*] checkSuExists() → false");
        return false;
    };

    RootBeer.checkForDangerousProps.implementation = function () {
        console.log("[*] checkForDangerousProps() → false");
        return false;
    };

    RootBeer.checkForRWPaths.implementation = function () {
        console.log("[*] checkForRWPaths() → false");
        return false;
    };

    RootBeer.checkForRootNative.implementation = function () {
        console.log("[*] checkForRootNative() → false");
        return false;
    };

    RootBeer.checkForMagiskBinary.implementation = function () {
        console.log("[*] checkForMagiskBinary() → false");
        return false;
    };

    RootBeer.checkForNativeLibraryReadAccess.implementation = function () {
        console.log("[*] checkForNativeLibraryReadAccess() → false");
        return false;
    };

    RootBeer.canLoadNativeLibrary.implementation = function () {
        console.log("[*] canLoadNativeLibrary() → false");
        return false;
    };

    RootBeer.checkForBinary.overload('java.lang.String').implementation = function (binary) {
        console.log("[*] checkForBinary(" + binary + ") → false");
        return false;
    };

    // Overloaded methods — both signatures required
    RootBeer.detectRootManagementApps.overload().implementation = function () {
        console.log("[*] detectRootManagementApps() → false");
        return false;
    };
    RootBeer.detectRootManagementApps.overload('[Ljava.lang.String;').implementation = function (apps) {
        console.log("[*] detectRootManagementApps(String[]) → false");
        return false;
    };

    RootBeer.detectPotentiallyDangerousApps.overload().implementation = function () {
        console.log("[*] detectPotentiallyDangerousApps() → false");
        return false;
    };
    RootBeer.detectPotentiallyDangerousApps.overload('[Ljava.lang.String;').implementation = function (apps) {
        console.log("[*] detectPotentiallyDangerousApps(String[]) → false");
        return false;
    };

    RootBeer.detectRootCloakingApps.overload().implementation = function () {
        console.log("[*] detectRootCloakingApps() → false");
        return false;
    };
    RootBeer.detectRootCloakingApps.overload('[Ljava.lang.String;').implementation = function (apps) {
        console.log("[*] detectRootCloakingApps(String[]) → false");
        return false;
    };

    console.log("[*] All RootBeer methods hooked — tap [CHECK ROOT]");
});
```

```bash
frida -U -n "Allsafe" -l root_bypass_full.js
```

**Result: "Congrats, root is not detected!"** ✅

### Errors Encountered and Resolved

**Error 1 — Overloaded method without signature:**
```
Error: detectRootManagementApps(): has more than one overload, use .overload(<signature>)
    .overload()
    .overload('[Ljava.lang.String;')
```
**Fix:** Use `.overload()` and `.overload('[Ljava.lang.String;')` for each overloaded method.

**Error 2 — Undefined method (wrong name):**
```
TypeError: cannot set property 'implementation' of undefined
```
**Fix:** Enumerate actual methods with `getDeclaredMethods()` before writing the script. `checkForRootCloaking` → `detectRootCloakingApps`, `checkForRWSystem` → `checkForRWPaths`.

**Error 3 — Stale frida-server:**
```
Unable to start: Error binding to address 127.0.0.1:27042: Address already in use
```
**Fix:** `pkill frida-server && ./frida-server &`

### Proof of Concept

```
Before bypass: [CHECK ROOT] → "Sorry, your device is rooted!"
After Attack 1: frida -U -n "Allsafe" -l root_bypass.js
                [CHECK ROOT] → "Congrats, root is not detected!"
After Attack 2: frida -U -n "Allsafe" -l root_bypass_full.js
                [CHECK ROOT] → "Congrats, root is not detected!"
```

📸 Evidence: `evidence/`
- `1_challenge_access.png` — Allsafe menu, Root Detection selected
- `2_challenge_brief.png` — Challenge 16 mission briefing + "Sorry, your device is rooted!"
- `3_root_detection_code.png` — JADX decompiled RootDetection class
- `4_successful_root_bypass.png` — "Congrats, root is not detected!" via Attack 1
- `5_frida_bypass.png` — "Congrats, root is not detected!" via Attack 2
- `6_root_detection_methods.png` — Frida method enumeration output
- `7_frida_server_error.png` — Stale session error + pkill fix

---

## 7. Impact

**In a production application:**

Root detection is a primary control in banking, fintech, and enterprise mobile apps. Its bypass enables:

**Elevated privilege abuse:** A rooted device gives the attacker access to app sandboxes, the ability to read private storage, extract keystore material, and intercept IPC. Root detection is the gatekeeper — bypassing it removes the warning system entirely.

**Dynamic instrumentation platform:** Frida itself is the tool used to bypass root detection. A bypassed root check means the app will also not detect Frida's presence, SSL unpinning hooks, or any other instrumentation an attacker deploys afterward. The root bypass is typically the first step in a full app compromise chain.

**Sensitive feature access:** Banking apps use root detection to gate high-risk operations — large transfers, new payee addition, PIN changes. Bypassing root check grants access to these flows on a compromised device.

**Regulatory non-compliance:** PCI-DSS, GDPR, and financial services regulations in multiple jurisdictions require that apps processing sensitive data implement and maintain tamper resistance. A bypassable root check is a compliance failure.

**Who is affected:** Any user whose data is processed by an app relying solely on client-side root detection. The bypass requires only a laptop, ADB access, and 5 minutes.

---

## 8. Remediation

### Why Client-Side Root Detection Always Fails

The fundamental issue is not which library is used or how many checks it performs. It is that the detection result is a boolean evaluated on a device the attacker controls. Any boolean can be overridden.

### Layered Approach (Defence in Depth)

```kotlin
// ❌ CURRENT — single client-side library call
if (RootBeer(context).isRooted()) { deny() }

// ✅ IMPROVED — layered, server-confirmed integrity
fun performSensitiveOperation() {

    // Layer 1: Client-side check (friction, not trust)
    if (RootBeer(context).isRooted()) {
        logThreatSignal("root_detected")
        // Don't block yet — attacker knows to bypass this
    }

    // Layer 2: Google Play Integrity API (server-verified)
    val integrityManager = IntegrityManagerFactory.create(context)
    val request = IntegrityTokenRequest.newBuilder()
        .setNonce(serverNonce)   // server-generated, single-use
        .build()
    val token = integrityManager.requestIntegrityToken(request).await()

    // Layer 3: Send token to your backend for verification
    val verdict = api.verifyIntegrity(token)
    if (!verdict.deviceIntegrity.meetsBasicIntegrity()) {
        deny("Device integrity check failed")
    }
}
```

### Specific Recommendations

- **Google Play Integrity API:** Replaces SafetyNet (deprecated). The device attestation verdict is verified server-side — the client cannot forge it. This is the only mechanism that cannot be bypassed by client-side Frida hooks alone.
- **Certificate pinning on integrity check traffic:** Prevents MITM of the integrity verification call.
- **Obfuscate detection logic:** Use ProGuard/R8 aggressively. Rename `isRooted` to something non-descriptive. This raises the bar from trivial to moderate — not a fix, but friction.
- **Native checks:** Implement root detection in a native library (JNI). Harder to hook with Java-layer Frida — requires `frida-gadget` or native interception. Still bypassable, but requires more attacker skill.
- **Treat root as a risk signal, not a hard block:** Log root detection events to a backend SIEM. Use adaptive authentication (require re-verification, limit transaction amounts) rather than outright denial — better UX, same security signal.

### Verifying the Fix

```bash
# Test without Frida — confirm detection still fires
adb connect 192.168.240.112:5555
# [CHECK ROOT] → "Sorry, your device is rooted!"  ← expected

# Test with Frida root_bypass.js — confirm server-side check still fails
frida -U -n "Allsafe" -l root_bypass.js
# [CHECK ROOT] → server rejects integrity token → operation denied  ← expected
```

---

## 9. Detection / Testing Notes

**Manual approach:**
1. Decompile APK — search for `RootBeer`, `isRooted`, `checkRoot`, `SuExists`, `su` string literals
2. Identify the boolean gate — trace from detection call to allow/deny branch
3. Hook the boolean return with Frida — if the app grants access, root detection is bypassable

**SAST signals:**
- Import of `com.scottyab.rootbeer` with no additional native or server-side verification
- Single boolean gate controlling access to sensitive functionality
- MobSF flags `RootBeer` usage and notes it is bypassable

**Frida detection enumeration (generic):**
```javascript
// Enumerate all boolean methods in a suspect class
Java.enumerateMethods("com.scottyab.rootbeer.RootBeer!*").forEach(function(c) {
    c.classes.forEach(function(cls) {
        cls.methods.forEach(function(m) {
            console.log(cls.name + "." + m.name);
        });
    });
});
```

**Key pentesting insight — always enumerate before hooking:**
Never assume method names from documentation or prior write-ups match the compiled version. Use `getDeclaredMethods()` to get ground truth before writing the bypass script.

---

## 10. References

- **OWASP MASTG:** [MASTG-TEST-0045 — Testing Anti-Reversing Defenses](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0045/)
- **OWASP MASVS:** [MASVS-RESILIENCE-1](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/)
- **OWASP Mobile Top 10:** [M8 — Security Misconfiguration](https://owasp.org/www-project-mobile-top-10/)
- **RootBeer Library:** [github.com/scottyab/rootbeer](https://github.com/scottyab/rootbeer)
- **Google Play Integrity API:** [developer.android.com/google/play/integrity](https://developer.android.com/google/play/integrity)
- **Frida Java API:** [frida.re/docs/javascript-api/#java](https://frida.re/docs/javascript-api/#java)
- **Allsafe:** [github.com/t0thkr1s/allsafe](https://github.com/t0thkr1s/allsafe)
