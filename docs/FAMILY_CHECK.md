# Family phone page

The ShieldEdge device (Raspberry Pi 5, or a laptop) serves a page on the home Wi-Fi. It opens on the **Home** tab, a home safety screen that needs no typing: is the home protected, what ShieldEdge stopped this week, and a big red **"I clicked a link / I paid money"** button. **Check a message** is the second tab, for when someone wants to ask about an SMS, WhatsApp forward, link or QR code. Everything is in Hindi (the default), Hinglish or English. Nothing leaves the house.

| Home (Hindi, a hacked TV found on the Wi-Fi) | "I clicked a link / I paid money" |
|---|---|
| ![Home safety screen in Hindi](family_home_safety_hindi.png) | ![Emergency steps in Hindi](family_emergency_hindi.png) |

**Home tab**
- **Status card:** green "आपका घर सुरक्षित है" (your home is protected) with what is running (scam shield, Wi-Fi watch); red when the Wi-Fi watch has found a problem; amber when the home protection is not running.
- **This week:** scam websites blocked by the shield, scam messages caught (checked here or warned by the companion app at home), Wi-Fi problems found.
- **What ShieldEdge stopped:** a timeline with the time and the family member's device ("Papa ka phone"; each phone can name itself under "Name this phone"). It stores only the kind of event, the device address and a domain or type, never message text (`models/local/family_events.json`, mode 600, last 300 events).
- **Emergency steps** in the order that matters: call 1930, block card/UPI from the bank app, remove screen-sharing apps, change PINs and passwords, complain at cybercrime.gov.in with screenshots, and warn the family about "recovery" calls (a second scam).
- **Read aloud** reads the status and the week's numbers.

![Hindi electricity cut-off scam checked on a phone](family_check_hindi.png)

## Start it
```bash
python shieldedge.py --family              # prints the address and a random 6-digit household PIN
python shieldedge.py --family --pin 4821   # or choose the PIN
```
On each phone (same Wi-Fi): open `http://<device address>:8090` (the address comes from `hostname -I` on the device), enter the PIN once, then use the browser menu → **Add to Home screen**. It then opens like an app.

The page picks Hindi automatically on phones set to Hindi. The language buttons switch at any time.

## Using it
- **Paste:** long-press the message in Messages or WhatsApp → Copy → open ShieldEdge → paste → **Check it**.
- **Share (needs HTTPS, below):** select the message → **Share → ShieldEdge**. It opens and checks the message at once.

- **QR codes:** tap **Check a QR code** and take a photo, or pick a screenshot (for example a QR someone sent on WhatsApp). The device decodes it, deletes the image, and checks what is inside:
  - a **UPI payment QR** always gets a plain line about whom it pays (and how much, if the amount is preset). It is flagged as a **scam** when its note promises that you will *receive* money (refund, prize, cashback, KYC), and as **suspicious** when the amount is preset or a personal UPI ID uses a bank's or company's name. Scanning a UPI QR always sends money from you; you never need a QR or your UPI PIN to receive money;
  - a link is checked like any link, and plain text like an SMS.

![UPI refund QR scam explained in Hindi](family_upi_qr_hindi.png)

For flagged messages the page shows a red or yellow warning, the reasons (masked numbers, the suspicious link), the vetted steps (do not click, never share OTP/UPI PIN, report on Sanchar Saathi or cybercrime.gov.in) and a big **Call 1930** button.

## On-device Llama for more detail
For English answers on a flagged message, an **Explain in more detail** button asks Llama 3.2 1B-Instruct (INT4, ExecuTorch) on the ShieldEdge device for a fuller explanation. It runs one request at a time, goes through the same validator as everywhere else, and falls back to the vetted template if the output fails. Measured: 5.8 s on the laptop for a Hinglish KYC scam; about 8 s is expected on the Pi. Hindi and Hinglish keep the vetted text, because in our tests the 1B model wrote empty Hindi and twice reversed the safety advice.

## Made for the whole family
- **सुनें / Read it aloud:** a speaker button reads the verdict, the reasons and the steps with the phone's own voice (Hindi voice for Hindi, Indian English otherwise), a little slower than normal. Useful for grandparents and for anyone who reads slowly.
- **A+:** larger text everywhere. The phone remembers the setting.
- **शिकायत करें / Report it:** after a scam verdict the page prepares the details a complaint needs: the type of fraud, the *scammer's* phone numbers, UPI IDs and links, the message and the time. Copy them into cybercrime.gov.in or Sanchar Saathi (Chakshu), or read them out on a 1930 call. Nothing about the family is included, and bank toll-free numbers are not listed as scammer numbers.

![Wrong-payment scam with report details, Hindi, large text](family_report_hindi.png)

- **क्या यह जवाब सही था? / Was this answer right?:** two buttons under every answer. ShieldEdge keeps only a running count per verdict (models/local/family_feedback.json) so the household can see how often it was right. If the family ticks the **save an anonymised copy** box (off by default, remembered per phone), the message is anonymised first (names, numbers, UPI IDs, link paths, OTPs removed) and stored with the family's label in `data/collected/raw/family_page.csv`, the format of the [SMS collection kit](../data/collection/README.md). Nothing is saved if personal data is still detected, the raw text is never stored, and nothing leaves the house. Run `data/collection/prepare.py` to turn it into training and test data.

## Home Wi-Fi alerts
The same page can show what ShieldEdge sees on the home network, for every device on the Wi-Fi (phones, smart TV, cameras), not just the one it runs on:
```bash
sudo tcpdump -i wlan0 -U -w - | python shieldedge.py --family --live -
# or, once tcpdump has capture rights:  python shieldedge.py --family --live wlan0
```
- When a device starts scanning other devices (a typical sign it has been hacked), or connects to a known remote-control or botnet port, a red **घर के Wi-Fi पर समस्या / Problem on your home Wi-Fi** card appears on every family phone. It names the device's address, explains the problem in the chosen language and lists what to do. The phone vibrates when a new alert arrives (the page checks every 15 seconds while open).
- To avoid crying wolf, a whole scan gives one card, the same device and port give at most one card per 10 minutes, and traffic the model merely finds unusual is not shown. It stays on the technical dashboard (`--web`).
- **What it can see:** as a normal device on the Wi-Fi, the Pi sees scans that reach it (a hacked device probing the network also probes the Pi) and broadcasts. It does not see other devices' traffic to the internet unless it is the access point or router, or the router mirrors traffic to it (see [HOME_SETUP.md](HOME_SETUP.md)). `--beacons` needs that wider view to be useful for other devices.
- **Scam shield (`--shield`):** the strongest protection, because nobody has to check anything. The ShieldEdge device answers the home's DNS and blocks scam domains the moment someone taps the link, from SMS, WhatsApp or anywhere, and the family page shows "ShieldEdge blocked … for this device". Setup: [HOME_SETUP.md](HOME_SETUP.md), step 3b.
- **Phishing sites opened at home (DNS watch):** when any device looks up a known-pattern phishing domain (for example `sbi-kyc-help.xyz`), the family page shows which device and what to do. Only strong cases count: a phishing verdict plus a cheap scam domain ending, free hosting or a brand name with extra words. In tests it flagged 0 of 126 everyday app and CDN hostnames after adding CRED's domain (1 before), and caught 32 of 32 scam domains. Lookups over encrypted DNS ("Private DNS" on Android, DNS-over-HTTPS) cannot be seen.
- **Experimental: `--beacons`.** This also alerts when one device starts contacting a server like clockwork (a hacked camera "calling home"), but only for patterns that are new since the baseline and used by a single device, because phones, TVs and sync clients are regular too. It needs a baseline learned with this version, and it has only been tested on simulated traffic so far.
- First run `--learn-baseline` on about 10 minutes of normal traffic (see the README), so the model knows what is normal for this home.

![Home Wi-Fi alert on the family page](family_home_wifi_hindi.png)

*Status (23 Dec 2026):* tested with recorded captures in headless Chrome. It still needs a real home network and the Pi.

## Enable "Share → ShieldEdge" on Android (one-time)
Android only offers web apps in the share sheet when they are served over HTTPS. At home that means a small local certificate authority whose certificate is installed on the family phones:
```bash
# on the ShieldEdge device; replace 192.168.1.50 with its address
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout ca.key -out ca.crt -subj "/CN=ShieldEdge Home CA"
openssl req -newkey rsa:2048 -nodes -keyout se.key -out se.csr -subj "/CN=shieldedge.local"
printf "subjectAltName=IP:192.168.1.50,DNS:shieldedge.local\n" > san.ext
openssl x509 -req -in se.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -out se.crt -extfile san.ext
python shieldedge.py --family --tls se.crt se.key
```
Copy `ca.crt` to each phone and install it: **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**. Open `https://192.168.1.50:8090`, then **Add to Home screen**. ShieldEdge then appears in the share sheet. Keep `ca.key` private, and off the phones and off GitHub.

*Status (23 Dec 2026):* tested in desktop Chrome at phone size, both pasting and sharing via `/share`. The HTTPS share sheet still needs to be tried on a real Android phone.

## Privacy and safety
- It listens only on the home network. No cloud, no account, no app store.
- A household PIN (at least 4 digits, 6 recommended; repeated or sequential digits trigger a warning) is needed on every device except the ShieldEdge device itself. After 5 wrong tries in a minute that phone has to wait, and after 20 wrong tries in a minute across the household everyone waits, so several devices cannot guess faster together.
- The page cannot be shown inside another site (anti-clickjacking headers and a strict Content-Security-Policy). Photos larger than 8 MB or 40 megapixels are refused before decoding, and are deleted right after.
- Only a SHA-256 hash of each flagged message goes into the local audit log, as everywhere else in ShieldEdge. Shared text reaches the page through the URL fragment, which never goes to a server log.
- The answer uses the same detectors and the same vetted, human-written explanations and steps as the rest of ShieldEdge. Hindi and Hinglish never come from the language model.
