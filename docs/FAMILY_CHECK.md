# Family phone check

The ShieldEdge device (Raspberry Pi 5, or a laptop) serves a page on the home Wi-Fi. Anyone in the family can open it on their phone and check a suspicious SMS, WhatsApp forward or link. The answer comes back in English, Hindi or Hinglish, with what to do. Nothing leaves the house.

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

For flagged messages the page shows a red or yellow warning, the reasons (masked numbers, the suspicious link), the vetted steps (do not click, never share OTP/UPI PIN, report on Sanchar Saathi or cybercrime.gov.in) and a big **Call 1930** button.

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
- A household PIN is needed on every device except the ShieldEdge device itself. After 5 wrong tries in a minute that phone has to wait.
- Only a SHA-256 hash of each flagged message goes into the local audit log, as everywhere else in ShieldEdge. Shared text reaches the page through the URL fragment, which never goes to a server log.
- The answer uses the same detectors and the same vetted, human-written explanations and steps as the rest of ShieldEdge. Hindi and Hinglish never come from the language model.
