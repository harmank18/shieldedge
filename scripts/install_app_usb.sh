#!/usr/bin/env bash
# ==============================================================================
# Put the ShieldEdge app on a family phone over a USB cable, ready to use.
#   ./scripts/install_app_usb.sh                              # install, allow it to see new messages, open it
#   ./scripts/install_app_usb.sh http://192.168.1.50:8090     # also fill in the home device's address
# Why a cable: in India, Google Play Protect can block apps that read notifications when they are downloaded in a
# browser, and Android 13+ hides the notification setting for them. That protects people from scam apps, so leave
# it on. Installing over a cable, by the person who sets ShieldEdge up, needs neither switched off.
# On the phone first: Settings > About phone > tap "Build number" 7 times, then Developer options > USB debugging.
# Switch USB debugging off again afterwards.
# ==============================================================================
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APK="${APK:-$REPO/android/ShieldEdgeCompanion/app/build/outputs/apk/release/app-release.apk}"
ADB="$(command -v adb || echo "${ANDROID_HOME:-$HOME/Android/Sdk}/platform-tools/adb")"
APP=in.shieldedge.companion

[[ -x "$ADB" ]] || { echo "adb not found: sudo apt install adb" >&2; exit 1; }
[[ -f "$APK" ]] || { echo "Build the app first (android/README.md): $APK is missing." >&2; exit 1; }
if [[ -n "${1:-}" && ! "$1" =~ ^https?://[A-Za-z0-9.:-]+$ ]]; then echo "Not an address: $1" >&2; exit 1; fi
if [[ "$("$ADB" get-state 2>/dev/null)" != "device" ]]; then
  echo "No phone found, or more than one. Connect one phone, switch on USB debugging and accept the question on its screen." >&2
  exit 1
fi

"$ADB" install -r "$APK"
"$ADB" shell pm grant "$APP" android.permission.POST_NOTIFICATIONS 2>/dev/null || true   # only asked for on Android 13+
"$ADB" shell cmd notification allow_listener "$APP/$APP.ScamListener"
if [[ -n "${1:-}" ]]; then
  "$ADB" shell am start -a android.intent.action.VIEW -d "shieldedge://setup?address=$1" >/dev/null
else
  "$ADB" shell am start -n "$APP/.MainActivity" >/dev/null
fi
echo "Installed. On the phone: enter the household PIN, press Save, and check that the bar at the top is green."
echo "Then switch USB debugging off again."
