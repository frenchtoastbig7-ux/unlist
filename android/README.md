# unlist for Android

The phone companion to [unlist](../README.md). An Edge Labs product. © 2026 Sovereign Edge Inc., MIT licence.

unlist runs on your own computer. This app is a window onto that copy, reached over
your Tailscale network: it holds no data of its own and talks to nothing else.

## What it does

- **Pairs** with your computer using the one-time code from unlist's Settings, Paired devices.
- **Summary**: exposure score per person and seven counts (listings to review, requests
  to approve, overdue, reappeared, removed and so on). Each opens the matching page.
- **Dashboard**: the same pages as on the computer, in a view that can load the paired
  computer and nothing else. Links to other sites open in the phone's browser.
- **Alerts** (optional): the phone asks the computer every 15 minutes, hour or six hours
  and notifies you when a count that needs you goes up. No push service, no Google
  services. The notification shows counts only.
- **Unpair**: deletes the token from the phone. If the device is removed on the computer
  instead, the app notices and unpairs itself.

Settings, pairing new devices and opening removal forms stay on the computer; unlist
refuses them from any remote device.

## What it keeps on the phone

| Kept | How |
| --- | --- |
| The computer's address and this phone's name | app preferences |
| The device token | AES-256-GCM, key in the Android Keystore |
| The last four watched counts and alert settings | app preferences |

Nothing from the dashboard is stored: the page cache and the session cookie are cleared
when the dashboard closes. The app is excluded from cloud backup and device transfer,
and release builds keep the screen out of screenshots and the recents view.

## Build

Needs JDK 17 or newer and the Android SDK (platform 37). Point `local.properties` at
the SDK (`sdk.dir=...`); that file is not committed.

```bash
./gradlew :app:assembleDebug :app:testDebugUnitTest :app:lintDebug
```

The debug app installs beside a release one as `com.sovereignedge.unlist.companion.debug`.

A release build is signed only when `~/.gradle/gradle.properties` supplies
`unlistcompanion.storeFile`, `.storePassword`, `.keyAlias` and `.keyPassword`.
Without them `:app:assembleRelease` writes an unsigned APK. No key is kept in this repo.

## Use it with your computer

1. On the computer, set up remote access in unlist (Settings, Remote access) and run
   the `tailscale serve` command shown there. See the main README.
2. Install Tailscale on the phone and sign in to the same tailnet.
3. Open the app, enter the computer's `…ts.net` name, then the code from
   Settings, Paired devices, Pair a device.

Release builds accept `https` only. A debug build also accepts plain `http` to
`10.0.2.2`, the emulator's route to the computer it runs on, for testing:

```bash
UNLIST_DATA_DIR=/tmp/unlist-test UNLIST_REMOTE_HOST=10.0.2.2 UNLIST_REMOTE_PORT=8788 uv run unlist-app --no-browser
```

Then enter `10.0.2.2:8788` in the app.

## Layout

```
app/src/main/java/com/sovereignedge/unlist/companion/
  Logic.kt        address, code and summary rules; plain Kotlin, unit-tested
  Api.kt          the three calls the app makes itself (docs/companion-api.md)
  Store.kt        preferences and the encrypted token
  Background.kt   the periodic check and the notification
  ui/             Connect, Home, Dashboard (web view), Settings
```

## Status

0.1.0, not released.

- Checked on an Android 16 emulator against a test unlist: pairing (wrong and right
  code), summary, dashboard pages, alert on a rising count, removal from the computer,
  unpair.
- Not yet tried on a real phone over Tailscale and HTTPS.
- The release variant builds, but has not been signed or run.
- Unpairing on the phone does not remove the device from the computer's list; the app
  says so and points to Settings, Paired devices.
