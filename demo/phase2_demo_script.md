# ShieldEdge Phase 2 demo: storyboard (draft, about 3 minutes)

The demo is built around a family at home, not around datasets. It is recorded on the **Raspberry Pi 5** (from 6 Jan) plus one Android phone on the same Wi-Fi, with the Pi offline from the internet the whole time. Every shot can be reproduced with the commands below.

## Rehearse on a laptop first (no Pi, no sudo)
`./scripts/demo_phase2.sh` starts the family page fed from a recorded home capture (normal traffic, a phishing lookup, the TV scanning the router) starts the scam shield on a spare port, and prints the messages to paste and the lookup to try, in order. Open http://127.0.0.1:8090 in a phone-sized browser window. Rehearsed this way on 25 Dec with the Android app on an emulator: warnings appeared 0.5 to 1.5 s after the message, the bank alert stayed quiet.

## Setup (before recording)
```bash
cd ~/shieldedge && source venv/bin/activate
python shieldedge.py --clear-logs
sudo timeout 600 tcpdump -i wlan0 -w normal.pcap && python shieldedge.py --learn-baseline normal.pcap   # once, on a quiet evening
sudo EXTRA_ARGS="--shield" ./scripts/install_home_service.sh   # phone page + home Wi-Fi watch + scam shield, prints the PIN
python shieldedge.py --web --live wlan0 --no-replay      # technical dashboard (second terminal; needs tcpdump capture rights)
```
On the phone: open the family page, enter the PIN, then **Add to Home screen**. Under **Get instant warnings on this phone**, install the app and connect it (PIN, then allow it to see new messages). Set the Pi as the DNS server in the router (docs/HOME_SETUP.md, 3b) and turn Android Private DNS off. Send the messages from a second phone. Take the Pi off the internet without losing SSH: `sudo ip route del default`.

## Shots
| Time | Shot | Action | What it shows |
|---|---|---|---|
| 0:00–0:15 | The problem | title card: real 2025 smishing numbers (IMC reports in our data) | scams in Hindi and Hinglish reach families every day |
| 0:15–0:25 | The device | Pi next to the router; `ping -c1 8.8.8.8` → unreachable | everything runs at home, offline |
| 0:25–0:45 | Papa's KYC scam (Hindi) | nobody touches the phone: the SMS arrives | the app's red Hindi warning **धोखाधड़ी: लिंक न खोलें** appears by itself within a couple of seconds |
| 0:45–0:55 | Mummy's electricity threat | the SMS arrives | **कॉल या जवाब न करें**: there is no link in this one, so the warning says not to call |
| 0:55–1:05 | Papa taps the link anyway | tap the link in the KYC message | the page does not open: the scam shield blocked it; the Home tab shows who and when |
| 1:05–1:15 | Real bank alert | a genuine debit SMS arrives | nothing: no false alarm |
| 1:15–1:25 | "Is this real?" | paste the `bl0ck3d` version into the family page | still caught; reasons, steps and the Call 1930 button |
| 1:25–1:55 | Hacked device on the Wi-Fi | laptop on the Wi-Fi runs `nmap -sT -p 1-2000 <TV or router IP>` | within seconds a **घर के Wi-Fi पर समस्या** card on the phone (phone vibrates); dashboard shows the live flows and the scan alert |
| 1:55–2:20 | Why it is trustworthy | dashboard → flagged item → **Explain with Llama** (English) | Llama 3.2 1B on the Pi's Arm CPU explains; it never decides the verdict; Hindi/Hinglish use vetted text because the 1B model reversed safety advice in our tests |
| 2:20–2:35 | Nothing leaves the house | `ss -tunap \| grep -E "python\|llama_main"` | no outside connections; only hashes in the log |
| 2:35–2:50 | Measured, not claimed | `results/benchmarks.md`, `results/flow_benchmark_raspberry-pi-5.md`, `python -m pytest -q` | detection numbers, Pi speed, the test suite |
| 2:50–3:00 | Close | team | open source, built for Indian families |

## Narration notes
- Lead with people, not models: "Papa got this message on WhatsApp…".
- Say plainly what is measured and what is not yet field-tested.
- Name the Indian channels: 1930, cybercrime.gov.in, Sanchar Saathi (Chakshu).
- Mention every limitation the jury might ask about (lexical-only URLs, synthetic Indian SMS until the collection is done, one network testbed).
