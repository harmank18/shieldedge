# ShieldEdge Companion (Android): warn the moment a scam arrives

**Status (24 Dec 2026): builds, and tested on an Android 15 emulator.** Not yet tried on a real phone, or with the real Google Messages and WhatsApp apps.

What was checked on the emulator, using notifications posted through `adb`:
- **On-phone model:** gives the same prepared text and score (within 1e-6) as the trained Python model on 690 messages. About 2 ms per message; loading takes a few seconds, once.
- **At home** (family server running on the laptop): scam texts got the full Hindi or English warning; a bank debit alert and family chat stayed quiet.
- **Away from home** (server out of reach): a lottery scam and an `.apk` message got a Hindi warning; an OTP and family chat stayed quiet.
- **Chats:** a scam is caught even when newer messages follow it in the same notification, and again when it is sent again later.
- **Speed:** a warning showed about half a second after the message (1 to 3 seconds on a heavily loaded laptop), including `adb` overhead.

![Setup screen in Hindi: protection on, protection off](../docs/android_setup_hindi.png)

## Why
People tap the link in a scam SMS or WhatsApp message before checking anything. Copy-pasting into the family page needs a habit most people don't have. The companion app removes that step: it reads **new notifications** from Messages and WhatsApp. The moment a scam arrives it shows a high-priority **"⚠ धोखाधड़ी: लिंक न खोलें / Scam: do not open the link"** notification with the reason and the first step, often before the message has been opened.

## How it works
- `ScamListener` (a NotificationListenerService) takes the text and the sender (the notification title, for example `VM-SBIINB` or a phone number) from Google Messages, Samsung Messages, Xiaomi/stock SMS, WhatsApp, WhatsApp Business and Telegram.
- **At home:** it asks the ShieldEdge device on the home Wi-Fi (`POST /api/check`, the same API and household PIN as the family page). That gives the full check: the detectors, the household scam list, the sender check, and Hindi/Hinglish/English text.
- **On the phone, first:** the phone's own SMS model and `LocalRules` check the message in milliseconds and warn at once. If the home device answers, its fuller explanation replaces that warning, or withdraws it when the message is fine.
- **Away from home** the phone's own check is all there is. `LocalRules` catches only clear-cut cases: `.apk` files, screen-sharing apps, digital-arrest threats, cheap scam links with pressure words, and "scan the QR to receive money".
- Message text goes **only** to the ShieldEdge device on the home network, never to the internet. Nothing is stored on the phone except the settings.

**Measured (offline rules only, mirrored in Python from `LocalRules.kt` by `tests/test_android_rules.py`):** on the team-written held-out sets they catch **10 of 80 scams** with **0 of 67 genuine messages** flagged (0 of 903 UCI chats). They are a quiet safety net for clear-cut cases; the full check (the home device) is what catches the rest.

## The full SMS model on the phone (away from home)
`MobileModel.kt` is a port of `shieldedge/mobile_sms.py`, which is tested to give the same scores as the trained model (largest difference 1.3e-8 over 447 messages). Away from home, the app warns when the phone's own model scores a message at or above the scam threshold, as well as on the clear-cut rules. The model files (about 6.5 MB) are generated, not committed. The **Self-test** button in the app checks 10 golden messages against the expected scores.

Android, desktop Java and Python disagree about what `\w`, `\b` and `\s` match (Android also rejects Java's `(?U)` flag outright), so `MobileModel.kt` spells the character classes out. Run both test commands below after changing it: a pass on the laptop alone does not prove it works on a phone.

## Build and test
1. Generate the model files and test cases: `venv/bin/python models/export_sms_mobile.py`.
2. Install Android Studio, or the command-line SDK (platform 35, build-tools 34 and 35), and Java 17 or newer. Point `ANDROID_HOME` at the SDK, or write `sdk.dir=/path/to/Sdk` in `android/ShieldEdgeCompanion/local.properties`.
3. In `android/ShieldEdgeCompanion`:
   - `./gradlew assembleDebug` builds `app/build/outputs/apk/debug/app-debug.apk` (about 4 MB).
   - `./gradlew testDebugUnitTest` runs the checks on the laptop.
   - `./gradlew connectedDebugAndroidTest` runs the model and notification checks on a connected phone or emulator.
4. Install the APK on the phone (allow "install unknown apps").

To try a message without a second phone, on a debug build with notification access allowed:
`adb shell "cmd notification post -t 9823012938 test1 'You won Rs 25 lakh in KBC Lucky Draw. WhatsApp 7019283746'"`

## Set up on the phone
1. Open ShieldEdge, enter the device address printed by `--family` (for example `http://192.168.1.50:8090`), the household PIN and the language, then press **Save and connect**. It says whether the device was found and the PIN was right.
2. Tap **Allow ShieldEdge to see new messages** and enable ShieldEdge. The bar at the top turns green when protection is on. On Android 13+, also allow notifications.
3. Test: send the phone an SMS such as `Your SBI KYC is pending, update at http://sbi-kyc-help.xyz now`. A warning should appear within about a second.

## Limits and next steps
- Notification text can be shortened by the messaging app (long messages, grouped chats). The check uses what the notification shows.
- Not on the Play Store: notification access is a sensitive permission, so sideloading suits a family pilot.
- Next: run Llama through the ExecuTorch Android runtime for English explanations.
