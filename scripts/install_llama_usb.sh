#!/usr/bin/env bash
# ==============================================================================
# Copy Llama 3.2 1B (765 MB) to a phone that already has the ShieldEdge app, over a USB cable.
#   ./scripts/install_llama_usb.sh
# First install the app that can run it:
#   (cd android/ShieldEdgeCompanion && gradle assembleLlama)
#   APK=android/ShieldEdgeCompanion/app/build/outputs/apk/llama/app-llama.apk ./scripts/install_app_usb.sh
# For 64-bit Arm phones with 4 GB of memory or more. It never goes into the app or this repository: Meta's licence applies.
# To remove it again, uninstall the app.
# ==============================================================================
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ADB="$(command -v adb || echo "${ANDROID_HOME:-$HOME/Android/Sdk}/platform-tools/adb")"
TO=/sdcard/Android/data/in.shieldedge.companion/files/llama
for f in "$REPO/executorch/llama3_2_1b_int4.pte" "$REPO/models/Llama-3.2-1B-Instruct/original/tokenizer.model"; do
  [[ -f "$f" ]] || { echo "Missing $f (see executorch/export_llama.sh)" >&2; exit 1; }
done
"$ADB" shell pm path in.shieldedge.companion >/dev/null || { echo "Install the app first: ./scripts/install_app_usb.sh" >&2; exit 1; }
# The app makes the folder when it opens; Android would not let it read one made from here
"$ADB" shell am start -n in.shieldedge.companion/.MainActivity >/dev/null
for _ in 1 2 3 4 5 6 7 8 9 10; do "$ADB" shell ls -d "$TO" >/dev/null 2>&1 && break; sleep 1; done
"$ADB" shell ls -d "$TO" >/dev/null || { echo "The app did not open. Unlock the phone and try again." >&2; exit 1; }
"$ADB" push "$REPO/executorch/llama3_2_1b_int4.pte" "$REPO/models/Llama-3.2-1B-Instruct/original/tokenizer.model" "$TO/"
echo "Done. A scam warning on the phone now has an \"Explain\" button."
