# ShieldEdge Companion (Android): warn the moment a scam arrives

**Status (23 Dec 2026): source written, not yet built or run.** The laptop has no Android SDK. Build it once the SDK is installed (below) and test on a real phone.

## Why
People tap the link in a scam SMS or WhatsApp message before checking anything. Copy-pasting into the family page needs a habit most people don't have. The companion app removes that step: it reads **new notifications** from Messages and WhatsApp. The moment a scam arrives it shows a high-priority **"⚠ धोखाधड़ी: लिंक न खोलें / Scam: do not open the link"** notification with the reason and the first step, often before the message has been opened.

## How it works
- `ScamListener` (a NotificationListenerService) takes the text and the sender (the notification title, for example `VM-SBIINB` or a phone number) from Google Messages, Samsung Messages, Xiaomi/stock SMS, WhatsApp, WhatsApp Business and Telegram.
- **At home:** it asks the ShieldEdge device on the home Wi-Fi (`POST /api/check`, the same API and household PIN as the family page). That gives the full check: the detectors, the household scam list, the sender check, and Hindi/Hinglish/English text.
- **Away from home** (device unreachable within 2.5 s): `LocalRules` catches only clear-cut cases offline: `.apk` files, screen-sharing apps, digital-arrest threats, cheap scam links with pressure words, and "scan the QR to receive money".
- Message text goes **only** to the ShieldEdge device on the home network, never to the internet. Nothing is stored on the phone except the settings.

**Measured (offline rules only, mirrored in Python from `LocalRules.kt` by `tests/test_android_rules.py`):** on the team-written held-out sets they catch **10 of 80 scams** with **0 of 67 genuine messages** flagged (0 of 903 UCI chats). They are a quiet safety net for clear-cut cases; the full check (the home device) is what catches the rest. Next step: the detectors on the phone itself.

## Build (once)
1. Install Android Studio, or the command-line SDK (platform 35, build-tools), and Java 17.
2. Open `android/ShieldEdgeCompanion` in Android Studio, which creates the Gradle wrapper, then **Build > Build APK(s)**. Or, with Gradle installed: `gradle wrapper && ./gradlew assembleDebug`.
3. Install `app/build/outputs/apk/debug/app-debug.apk` on the phone (allow "install unknown apps").

## Set up on the phone
1. Open ShieldEdge, enter the device address printed by `--family` (for example `http://192.168.1.50:8090`), the household PIN and the language (`hi`, `hinglish` or `en`), then press **Save**.
2. Tap **Allow notification access** and enable ShieldEdge. On Android 13+, also allow notifications.
3. Test: send the phone an SMS such as `Your SBI KYC is pending, update at http://sbi-kyc-help.xyz now`. A warning should appear within about a second.

## Limits and next steps
- Notification text can be shortened by the messaging app (long messages, grouped chats). The check uses what the notification shows.
- Not on the Play Store: notification access is a sensitive permission, so sideloading suits a family pilot.
- Next: run the detectors on the phone itself (export the SMS model to ONNX) so the full check also works away from home, and run Llama through the ExecuTorch Android runtime for English explanations.
