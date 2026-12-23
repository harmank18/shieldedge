# ShieldEdge Phase 2 demo: storyboard (draft, about 3 minutes)

The demo is built around a family at home, not around datasets. It is recorded on the **Raspberry Pi 5** (from 6 Jan) plus one Android phone on the same Wi-Fi, with the Pi offline from the internet the whole time. Every shot can be reproduced with the commands below.

## Rehearse on a laptop first (no Pi, no sudo)
`./scripts/demo_phase2.sh` starts the family page fed from a recorded home capture (normal traffic, a phishing lookup, the TV scanning the router) and prints the messages to paste in order. Open http://127.0.0.1:8090 in a phone-sized browser window.

## Setup (before recording)
```bash
cd ~/shieldedge && source venv/bin/activate
python shieldedge.py --clear-logs
sudo timeout 600 tcpdump -i wlan0 -w normal.pcap && python shieldedge.py --learn-baseline normal.pcap   # once, on a quiet evening
sudo tcpdump -i wlan0 -U -w - | python shieldedge.py --family --live - --pin 4821   # phone page + home Wi-Fi watch
python shieldedge.py --web --live wlan0 --no-replay      # technical dashboard (second terminal; needs tcpdump capture rights)
```
On the phone: open the family page, enter the PIN, then **Add to Home screen**. For the share shot, set up HTTPS first (docs/FAMILY_CHECK.md). Take the Pi off the internet without losing SSH: `sudo ip route del default`.

## Shots
| Time | Shot | Action | What it shows |
|---|---|---|---|
| 0:00–0:15 | The problem | title card: real 2025 smishing numbers (IMC reports in our data) | scams in Hindi and Hinglish reach families every day |
| 0:15–0:25 | The device | Pi next to the router; `ping -c1 8.8.8.8` → unreachable | everything runs at home, offline |
| 0:25–0:50 | Papa's KYC scam (Hindi) | on the phone: WhatsApp message → **Share → ShieldEdge** | red Hindi warning, reasons, steps, Call 1930 button, in about a second |
| 0:50–1:05 | Mummy's electricity threat (Hinglish) | paste; switch the language to Hinglish | masked private number, deadline pressure, steps |
| 1:05–1:15 | Real bank alert | paste a genuine SBI debit SMS | green, no false alarm |
| 1:15–1:25 | Disguised scam | paste the `bl0ck3d` / zero-width version | still caught |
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
