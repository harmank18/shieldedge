# ShieldEdge Companion (Android): warn the moment a scam arrives

**Status (25 Dec 2026): builds, and tested on an Android 15 emulator.** Not yet tried on a real phone, or with the real Google Messages and WhatsApp apps.

What was checked on the emulator, using notifications posted through `adb`:
- **On-phone model:** gives the same score, verdict and reasons as the Python detector on 824 messages. About 2 ms per message; loading takes a few seconds, once.
- **At home** (family server running on the laptop): scam texts got the full Hindi or English warning; a bank debit alert and family chat stayed quiet.
- **Away from home** (server out of reach): a lottery scam and an `.apk` message got a Hindi warning; an OTP and family chat stayed quiet.
- **A code during a call:** when an OTP arrives while the person is on a phone or internet call, the app shows "do not tell this code to the caller". Not on a call, it stays quiet. (Tried with a simulated phone call; internet calls use the same Android signal but were not tried.)
- **Chats:** a scam is caught even when newer messages follow it in the same notification, and again when it is sent again later.
- **Speed:** a warning showed about half a second after the message (1 to 3 seconds on a heavily loaded laptop), including `adb` overhead.

![Setup screen in Hindi: protection on, protection off](../docs/android_setup_hindi.png)

![Warning when a code arrives during a call, in Hindi](../docs/android_code_on_call_hindi.png)

## Why
People tap the link in a scam SMS or WhatsApp message before checking anything. Copy-pasting into the family page needs a habit most people don't have. The companion app removes that step: it reads **new notifications** from Messages and WhatsApp. The moment a scam arrives it shows a high-priority **"⚠ धोखाधड़ी: लिंक न खोलें / Scam: do not open the link"** notification with the reason and the first step, often before the message has been opened.

## How it works
- `ScamListener` (a NotificationListenerService) takes the text and the sender (the notification title, for example `VM-SBIINB` or a phone number) from Google Messages, Samsung Messages, Xiaomi/stock SMS, WhatsApp, WhatsApp Business and Telegram.
- **At home:** it asks the ShieldEdge device on the home Wi-Fi (`POST /api/check`, the same API and household PIN as the family page). That gives the full check: the detectors, the household scam list, the sender check, and Hindi/Hinglish/English text.
- **On the phone, first:** the phone runs the same SMS detector as the home device (the model and all the rules, only without the trained link model) and warns in milliseconds. If the home device answers, its fuller explanation replaces that warning, or withdraws it when the message is fine.
- **Red or amber:** red "scam" when there is a reason to show; amber "be careful" when only the model is sure. Anything weaker stays quiet.
- **Sender check:** a personal number that claims to be a bank is a warning sign for SMS only. In WhatsApp and Telegram everyone has a personal number, so the sender is ignored there.
- Message text goes **only** to the ShieldEdge device on the home network, never to the internet. Nothing is stored on the phone except the settings.

**Measured away from home** (team-written held-out sets, `tests/test_phone_detector.py`): warns on **75 of 80 scams** and **0 of 67 genuine messages**. Before the rules ran on the phone it was 50 of 80, and only 1 of 20 in Hindi script (now 18 of 20). Marathi: 9 of 10 scams, 0 of 10 genuine (a machine-written set scored once after the rules were written). In nine scripts the model cannot read (Tamil, Bengali, Urdu...) only fake links, and private numbers next to an organisation's name, bring a warning.

## The detector on the phone
`MobileModel.kt` is the trained model and `Detector.kt` the rule layer of `shieldedge/sms_detector.py`. The phone keeps no word lists or patterns of its own: `models/export_sms_mobile.py` writes them, with the Hindi and Hinglish wording, to `rules.json` next to the model files (about 6.5 MB, generated, not committed). **After changing a rule in Python, run the exporter and rebuild the app.** The tests compare text, score, verdict and every reason in three languages on 726 messages. The **Self-test** button in the app checks 10 golden messages.

Android, desktop Java and Python disagree about what `\w`, `\b` and `\s` match (Android also rejects Java's `(?U)` flag outright), so `PyRegex.kt` spells the character classes out. Run both test commands below after changing it: a pass on the laptop alone does not prove it works on a phone.

## Build and test
1. Generate the model files and test cases: `venv/bin/python models/export_sms_mobile.py`.
2. Install Android Studio, or the command-line SDK (platform 35, build-tools 34 and 35), and Java 17 or newer. Point `ANDROID_HOME` at the SDK, or write `sdk.dir=/path/to/Sdk` in `android/ShieldEdgeCompanion/local.properties`.
3. In `android/ShieldEdgeCompanion`:
   - `./gradlew assembleDebug` builds `app/build/outputs/apk/debug/app-debug.apk` (about 4 MB).
   - `./gradlew testDebugUnitTest` runs the checks on the laptop.
   - `./gradlew connectedDebugAndroidTest` runs the model and notification checks on a connected phone or emulator.
4. Install it with a USB cable: `./scripts/install_app_usb.sh http://192.168.1.50:8090` (from the repository folder). It also allows ShieldEdge to see new messages.

**Why not just download it?** The family page does offer the app, but on a real phone in India the download may be refused. Google says Play Protect there [blocks browser-installed apps](https://blog.google/intl/en-in/products/launching-enhanced-fraud-protection-pilot-in-india/) that ask for permissions fraud apps misuse to read codes, and Android 13+ [restricts notification access](https://support.google.com/android/answer/12623953?hl=en) for such apps. We have not tried this on a real phone yet. Do not ask families to switch these protections off: scammers ask for exactly that.

To try a message without a second phone, on a debug build with notification access allowed:
`adb shell "cmd notification post -t 9823012938 test1 'You won Rs 25 lakh in KBC Lucky Draw. WhatsApp 7019283746'"`

## Set up on the phone
1. Open ShieldEdge, enter the device address printed by `--family` (for example `http://192.168.1.50:8090`), the household PIN and the language, then press **Save and connect**. It says whether the device was found and the PIN was right.
2. Tap **Allow ShieldEdge to see new messages** and enable ShieldEdge. The bar at the top turns green when protection is on. On Android 13+, also allow notifications.
3. Test: send the phone an SMS such as `Your SBI KYC is pending, update at http://sbi-kyc-help.xyz now`. A warning should appear within about a second.

## Limits and next steps
- **Messages with a one-time code are hidden from the app on Android 15 and later:** Android shows it "Sensitive notification content hidden" instead (seen on the emulator). A scam that contains such a code is therefore not checked on the phone; 1 of 1,045 real scam reports in our test set has one. The scam shield still covers its link at home.
- Notification text can be shortened by the messaging app (long messages, grouped chats). The check uses what the notification shows.
- Not on the Play Store: notification access is a sensitive permission, so sideloading suits a family pilot.
- Next: run Llama through the ExecuTorch Android runtime for English explanations.

## With Llama on the phone (experiment)
For 64-bit Arm phones with 4 GB of memory or more. A warning gets an "Explain" button; Llama 3.2 1B answers on the phone, offline.
```
cd android/ShieldEdgeCompanion && gradle assembleLlama && cd ../..
APK=android/ShieldEdgeCompanion/app/build/outputs/apk/llama/app-llama.apk ./scripts/install_app_usb.sh
./scripts/install_llama_usb.sh      # copies the 765 MB model file over the cable
```
The speed is shown under each answer. Results so far: `experiments/llm_explanations/README.md`.
