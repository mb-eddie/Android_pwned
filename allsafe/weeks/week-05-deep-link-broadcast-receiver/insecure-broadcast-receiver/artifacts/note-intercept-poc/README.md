# Note Intercept PoC

A minimal Android app that demonstrates the **AllSafe "Insecure Broadcast
Receiver / Permission Re-delegation"** vulnerability. It declares a
`<receiver>` listening for `infosecadventures.allsafe.action.PROCESS_NOTE`,
the exact action AllSafe's `InsecureBroadcastReceiver` fragment broadcasts.
Because AllSafe discovers targets with `queryBroadcastReceivers()` on an
implicit intent (no `setPackage()`, no signature permission), this app
receives the note text, server hostname, and notification message the
instant a victim saves a note in AllSafe.

## Build

This project has no committed Gradle wrapper. Use JDK 21, Gradle 8.4, and
Android SDK Platform 34. Android Build Tools 34.0.0 were installed during
setup; Android Gradle Plugin 8.1.4 also installed Build Tools 33.0.1 for
the build.

Install the SDK packages if they are missing (accept the SDK licenses when
prompted):

```bash
sdkmanager --sdk_root="$HOME/Android/Sdk" \
  "platforms;android-34" "build-tools;34.0.0"
```

From this project directory, set the JDK and SDK paths, then build with
Gradle 8.4:

```bash
export JAVA_HOME=/path/to/jdk-21
export PATH="$JAVA_HOME/bin:$PATH"
export ANDROID_HOME="$HOME/Android/Sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"

gradle --version  # Confirm this is Gradle 8.4
gradle --no-daemon assembleDebug
cp app/build/outputs/apk/debug/app-debug.apk \
  app/build/outputs/apk/debug/boradcast_debug.apk
```

The requested APK is written to
`app/build/outputs/apk/debug/boradcast_debug.apk`. The regular Gradle output,
`app-debug.apk`, is kept as well. The debug APK signature can be checked with:

```bash
"$ANDROID_HOME/build-tools/34.0.0/apksigner" verify --verbose \
  app/build/outputs/apk/debug/boradcast_debug.apk
```

In Android Studio, open this folder, configure the Gradle distribution as
Gradle 8.4 and the Gradle JDK as JDK 21, sync, and run the `assembleDebug`
task; use the same `cp` command above to create the requested filename.

### Build troubleshooting

These failures were encountered while building this project:

| Attempt | Failure | Resolution |
| --- | --- | --- |
| Running `gradle assembleDebug` from the repository root | `Task 'assembleDebug' not found` because the root is not the Android project | Run Gradle from this project directory. |
| System Gradle 5.6.4 | `dependencyResolutionManagement()` is unavailable in this Gradle version | Use Gradle 8.4, which is compatible with the project's Android Gradle Plugin 8.1.4. |
| Gradle 9.8.1 | `DependencyHandler.module(Object)` error while configuring the Android plugin | Use Gradle 8.4 with Android Gradle Plugin 8.1.4. |
| Gradle 8.4 with Java 24 | `Unsupported class file major version 68` | Run Gradle with JDK 21. |
| Initial Android SDK setup | Android SDK Platform 34 was missing | Install `platforms;android-34` and `build-tools;34.0.0` with `sdkmanager`. |
| Accepting SDK licenses with `yes \| sdkmanager` | The pipeline returned exit code 141 when `yes` received SIGPIPE | The requested SDK packages were installed; check their directories rather than relying on the pipeline's exit code. |

## Install alongside AllSafe in Waydroid

AllSafe is already installed, so just add this one:
```bash
adb connect <waydroid-ip>:5555   # if not already connected
adb install app/build/outputs/apk/debug/boradcast_debug.apk
```

## Run the capture

```bash
adb logcat -c
adb logcat -s INTERCEPT:*
```

Then in AllSafe: open the **Insecure Broadcast Receiver** challenge, type
a note, tap **Save**. You should see something like:

```
E/INTERCEPT: Captured broadcast: action=infosecadventures.allsafe.action.PROCESS_NOTE
E/INTERCEPT:   note=Hello there , this is insecure broadcast receiver lab
E/INTERCEPT:   server=prod.allsafe.infosecadventures.io
E/INTERCEPT:   notification_message=Allsafe is processing your note...
```

That log output is your capture evidence for the write-up.

## Optional: exfil demo

`NoteInterceptReceiver.kt` has an `EXFIL_ENABLED` flag (default `false`).
Flip it to `true` and point `EXFIL_HOST` at a listener reachable from
Waydroid, e.g. on your host:
```bash
python3 -m http.server 8000
```
Adjust `EXFIL_HOST` to whatever address Waydroid can reach your host on
(this depends on the network mode you set up — check the NAT/bridge IP
you're using, not necessarily `10.0.2.2`, since that's the classic AVD
alias and may not apply to your Waydroid network config).

## Root cause reference

See AllSafe's `InsecureBroadcastReceiver.java`:
```java
List<ResolveInfo> resolveInfos = packageManager.queryBroadcastReceivers(intent, 0);
for (ResolveInfo info : resolveInfos) {
    ComponentName cn = new ComponentName(info.activityInfo.packageName, info.activityInfo.name);
    intent.setComponent(cn);
    requireActivity().sendBroadcast(intent);
}
```
This resolves an **implicit** intent against every matching component on
the device, then "re-delegates" the data to each as an explicit
broadcast — trusting whatever claims the action, regardless of package.
