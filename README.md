# ShieldEdge: On-Device Threat, Phishing & Scam Detection

**Bharat AI-SoC Student Challenge 2026–27 · Problem Statement 3: Cybersecurity & Digital Safety**

ShieldEdge checks **links, SMS messages and network flows** for phishing, scams and intrusions **entirely on
the device**. Nothing is sent to the cloud. When it finds a threat, **Llama 3.2 1B-Instruct runs locally
through ExecuTorch** (INT4, XNNPACK) and explains the problem in plain language. A vetted playbook then tells
the user what to do, with Indian reporting channels such as 1930, cybercrime.gov.in and Sanchar Saathi.

```
 URL / SMS / flow CSV / QR image
            │
            ▼
 ┌─────────────────────────── DETECTION  (deterministic, 3–13 ms) ──────────────────────────┐
 │ URL : char + word n-gram LR + 22 structural features → gradient boosting; official-domain│
 │       allowlist, brand-misuse and free-hosting rules                                     │
 │ SMS : word + char TF-IDF, calibrated LinearSVC; link, transactional and Hinglish rules   │
 │ Flow: kNN novelty score on 18 CICFlowMeter statistics (trained on benign traffic only)   │
 └──────────────────────────────────────────┬───────────────────────────────────────────────┘
                                            ▼
 DECISION ENGINE ─ SAFE → done (no LLM).  Otherwise: build *sanitised* evidence
                   (verdict, confidence, hostname/flow summary, signals; never raw SMS text)
                                            ▼
 ADVISORY ─ Llama 3.2 1B-Instruct, INT4 .pte, ExecuTorch llama_main + XNNPACK (Arm CPU)
            writes 2–3 sentences → validator (no invented links/numbers, no verdict
            contradiction) → else template.  Remediation always from the vetted playbook.
                                            ▼
 OUTPUT ─ verdict + explanation + steps;  local SQLite log stores SHA-256 hashes only
```

**Hardware:** Raspberry Pi 5 (4× Arm Cortex-A76, 8 GB), CPU only, no GPU/NPU and no internet connection.

**Demo video (2 minutes):** [watch on Google Drive](https://drive.google.com/file/d/12OS9qSvhOAMMcCyYEgRWhlCSWI0gbG1m/view?usp=drive_link)

**Final report (PDF):** [docs/shieldedge_report.pdf](docs/shieldedge_report.pdf): methodology, results, hardware
utilisation and optimisation techniques.

**Other documents:** [detailed technical notes](docs/technical_report.md) · [Raspberry Pi deployment guide](docs/PI_DEPLOYMENT.md) ·
[all benchmark results](results/benchmarks.md) · [demo video storyboard](demo/demo_script.md) · [jury questions and answers](docs/JURY_QA.md)

**Llama never decides the verdict.** It only explains. If the runner is missing, slow or produces bad
output, the user still gets the verdict and a template explanation.

## How it fits together (Phase 2)

```mermaid
flowchart LR
  subgraph Home["Home Wi-Fi"]
    P1["Family phones<br/>(paste / Share / QR photo)"]
    D1["TV, cameras, laptops"]
  end
  subgraph Pi["Raspberry Pi 5: ShieldEdge (offline)"]
    F["Family page<br/>PIN, EN / हिंदी / Hinglish"]
    DET["Detectors<br/>SMS · URL · UPI QR · .apk"]
    HH["Household scam list<br/>(confirmed scams, hashed)"]
    LG["Live guardian<br/>flow meter → kNN + baseline"]
    SC["Scan / DNS / beacon<br/>detectors"]
    TXT["Vetted explanations + steps<br/>(1930, Sanchar Saathi)"]
    LL["Llama 3.2 1B via ExecuTorch<br/>(English detail, validated)"]
  end
  P1 --> F --> DET --> TXT --> F
  DET <--> HH
  F -. "Explain in more detail" .-> LL
  D1 -. "packets (tcpdump)" .-> LG --> SC --> F
```

## How a family uses ShieldEdge (Phase 2)

ShieldEdge runs on one small device at home (a Raspberry Pi 5 next to the router). The family uses it from
their own phones through the home Wi-Fi ([family phone check](docs/FAMILY_CHECK.md)). Nothing goes to the
cloud, nobody needs an account, and it works in English, Hindi and Hinglish.

| Situation | What they do | What ShieldEdge shows |
|---|---|---|
| **Papa** gets a WhatsApp forward: *"आपका SBI खाता आज ब्लॉक हो जाएगा। तुरंत पैन अपडेट करें: http://sbi-pan-seva.top"* | Select → **Share → ShieldEdge** (or paste it) | Red **ख़तरा: यह धोखाधड़ी लगती है**. In Hindi: the link pretends to be SBI but is not SBI's website, plus the pressure words. Steps: do not click, banks never ask for PAN by SMS, report on Sanchar Saathi. A **Call 1930** button |
| **Mummy** gets *"Your electricity will be disconnected tonight. Call officer 98xxxxxx70 immediately"* | Paste it | Red warning: a threat with a deadline plus a *private mobile number* (shown masked). Real electricity boards do not do this |
| **Dadi** gets *"Rs 5,000 sent to you by mistake, please return it to 98…@ybl"* | Paste it | Red warning: asks to send money to a UPI ID under pressure. Steps: never send money back. Check the bank app yourself |
| The **smart TV** gets hacked and starts probing other devices on the Wi-Fi | Nothing: the Pi is one of the devices it probes | A **घर के Wi-Fi पर समस्या** (problem on the home Wi-Fi) card on every family phone, naming the TV's address. Steps: disconnect it, change the Wi-Fi and router passwords |
| **Anyone** taps a scam link straight from an SMS or WhatsApp, without checking | Nothing: the Pi is the home's DNS server (scam shield) | The scam site never opens ("Blocked by ShieldEdge"), and the family page shows which device it was. A genuine site can be unblocked there |
| A scam SMS or WhatsApp message **arrives** on a phone with the companion app | Nothing | A red "⚠ धोखाधड़ी: लिंक न खोलें" (scam: don't open the link) notification before the message is opened; for a phone-number scam it says not to call. Works away from home too: the phone checks by itself. The family page offers the app for download (tested on an Android 15 emulator, not yet on a real phone) |
| **Bhaiya** is selling a phone online; the "buyer" sends a QR: *"scan to receive ₹4,999"* | **Check a QR code** → photo or screenshot | Red warning in Hindi: this QR *pays* ₹4,999 to a personal UPI ID calling itself "SBI Refund Desk"; scanning a QR never gives you money |
| **Chachi** gets a WhatsApp *"Shaadi ka card bheja hai! Wedding_Invitation_Card.apk"*, or a "customer care" call asking her to install AnyDesk | Paste it | Red warning: an app file from outside the Play Store (or a screen-sharing app) can read OTPs and take over the phone. First step: *do not install; if already installed, switch off data and Wi-Fi, uninstall, call the bank and 1930* |
| **Papa** gets a video call from "CBI": *"you are under digital arrest, don't tell anyone, transfer money for verification"*, then a follow-up SMS | Paste the SMS | Red warning: a threat of arrest over a video call, which real officers never make, plus secrecy pressure. Genuine police advisories saying the same thing stay green |
| A scammer hides the words with invisible characters or `bl0ck3d` spellings to get past filters | Paste it | Still caught: text is normalised before checking (67% → 100% on our disguised test set) |
| A **real** bank alert *"Rs 1,250 debited from A/c XX4521 … -SBI"* | Paste it | Green **no warning signs** plus a reminder never to share an OTP. Avoiding false alarms matters as much as catching scams, or the family stops trusting it |

**Status:** every situation above works on the laptop with recorded traffic and test messages
(`tests/test_family.py`, screenshots in [docs/FAMILY_CHECK.md](docs/FAMILY_CHECK.md)). Next, in January:
run it on the Pi on a real home network, then a small pilot with the families who contribute messages to
the [consent-based SMS collection](data/collection/README.md).

---

## Results (all numbers measured and reproducible)

Measured on two devices: the development laptop (**Intel Core i5-1235U, x86_64, 15 GB RAM, Ubuntu 24.04**) and a
**Raspberry Pi 5** (**4× Arm Cortex-A76 @ 2.4 GHz, 8 GB RAM, Ubuntu 24.04 arm64**). Detection quality is identical
on both, because the models and decision rules are the same and deterministic. Pi outputs are in
[`results/raspberry-pi-5/`](results/raspberry-pi-5/); setup is in [docs/PI_DEPLOYMENT.md](docs/PI_DEPLOYMENT.md).
Source: [`results/benchmarks.md`](results/benchmarks.md), generated by `models/evaluate_models.py`.

### Detection quality (held-out data, deployed decision path, positive = any warning)

| Task | Test set | Samples (threats) | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---|---|---|---|---|---|---|
| URL phishing | Mitake held-out, **unseen domains**, max 50 URLs/site | 122,149 (43,265) | 92.9% | 95.9% | 0.944 | 4.0% | 0.992 |
| URL phishing | same test set, `PHISHING` verdicts only (strict) | 122,149 (43,265) | 98.4% | 89.2% | 0.936 | 0.8% | – |
| URL phishing | India challenge set (curated) | 65 (30) | 90.9% | 100% | 0.952 | 8.6% | 0.998 |
| SMS scam | **Real smishing 2022–25** held-out (IMC public reports + Mishra & Soni) | 1,510 (1,045) | 99.4% | 92.9% | 0.960 | 1.3% | 0.994 |
| SMS scam | Indian SMS, AI-generated, 7 languages (held-out 40%) | 632 (319) | 90.5% | 92.2% | 0.913 | 9.9% | 0.958 |
| SMS scam | UCI SMS Spam held-out, deduplicated (UK, 2011) | 1,034 (131) | 86.3% | 91.6% | 0.889 | 2.1% | 0.986 |
| SMS scam | India SMS test set (team-authored) | 60 (30) | 100% | 100% | 1.000 | 0.0% | 1.000 |
| Network anomaly | CIC-IDS-2017 **Friday** (trained on Monday benign) | 32,736 (12,736) | 96.2% | 99.9% | 0.980 | 2.5% | 0.992 |

Network detection rate by attack type: **DDoS 100%, Botnet C2 100%, Botnet (attempted) 100%, PortScan 99.6%**,
with 2.5% of Friday's benign flows flagged. The India sets are small and partly team-authored, so treat them as
sanity checks.

**Baselines on the same test sets** (from `models/evaluate_models.py`):

| Detector | Previous model | Current model | What changed |
|---|---|---|---|
| Network | Isolation Forest: F1 0.759, **DDoS 0%, Botnet C2 1.5%** | kNN novelty: **F1 0.980**, DDoS 100%, C2 100% | DDoS/C2 flows are ordinary feature by feature, but no benign flow has the same *combination*; the nearest-neighbour distance sees that, the forest's axis-aligned splits do not |
| SMS | trained on UCI (UK, 2011) + 70 team messages: real smishing F1 0.680 (**catches 51%**), Indian F1 0.782 (**29% false alarms**), UCI F1 0.958 | adds 10k real 2022–25 smishing reports, synthetic genuine service SMS and Indian code-mixed SMS: real smishing **F1 0.961 (93%)**, Indian **F1 0.895 (13.7%)**, UCI F1 0.890 | the old model only knew 2011 UK spam. Modern scams ("hi mum, new number", KYC, parcel fees) look different. The cost: more casual UK chats are flagged (UCI false alarms 0.6% → 2.2%), because modern "wrong number" scams deliberately sound like chat |
| URL | char n-grams, 157k URLs: F1 0.939, recall 94.9% | char + word n-grams, 315k URLs: **F1 0.944, recall 95.9%** | same false-positive rate; word tokens (`login`, `secure`, brand names) plus twice the data |

Models were chosen on validation data or cross-validation, except the network model: only Monday (benign) and
Friday (attacks) are available, so the Isolation Forest vs kNN comparison was made on Friday. Both are reported. The
kNN result does not hinge on a single feature: removing any one of the 18 features, including the TCP window size
(a known CIC-IDS-2017 artefact), keeps DDoS detection at 100%. Botnet detection does lean on its unusual service
port (8080).

### Why some numbers are lower than in earlier versions of this repo
Earlier versions reported numbers that were inflated by data leakage. We fixed the evaluation:
- **URL:** we now split by a fixed hash of the registered domain and keep at most 50 URLs per site. With a random
  split, 52% of test URLs shared a website with training data. Without the cap, one ad-tracking domain
  (`doubleclick.net`, ~3,000 near-identical URLs) alone moved the test false-positive rate by about 5 points
  depending on which split it fell into. An earlier "1.5% FPR" figure came from a split that happened to contain no
  such site.
- **SMS:** 403 duplicate messages are removed before the split, and 3,748 training messages that match a
  validation or test message in any dataset (the Mishra & Soni set partly overlaps UCI) are dropped.
- **Network:** benign test traffic now comes from a different day than training.

### On-device Llama (ExecuTorch, 10 runs, mean ± std) — laptop

| Program | Size | Load | Time to first token | Prefill | Decode | Full explanation | Peak RAM |
|---|---|---|---|---|---|---|---|
| `llama3_2_1b_int4.pte` (8da4w, g128, 4-bit embeddings) | 765 MB | 1.89 ± 0.07 s | 1.71 ± 0.11 s | 113 ± 3 tok/s | 34.0 ± 0.5 tok/s | 3.8 ± 0.2 s | 1.08 GB |
| `llama3_2_1b.pte` (bf16 baseline, 3 runs, earlier 343-token prompt) | 2.4 GB | 0.04 s | 191 ± 18 s | 1.8 ± 0.1 tok/s | 1.3 ± 0.0 tok/s | 264 ± 19 s | 2.52 GB |

Per token, INT4 is **63× faster at prefill and 26× faster at decoding**, and uses **2.3× less RAM** than the earlier bf16
export. Together with a shorter prompt, a full explanation went from about 4.4 minutes to under 4 seconds. INT4
loading takes longer because XNNPACK repacks the weights.

### On-device Llama — Raspberry Pi 5 (ExecuTorch `llama_main` built natively for aarch64, XNNPACK + Arm KleidiAI)

Same `llama3_2_1b_int4.pte` file as on the laptop (copied, not re-exported). 10 runs after warm-up, mean ± std.

| CPU threads | Load | Time to first token | Prefill | Decode | Full explanation | Peak RAM |
|---|---|---|---|---|---|---|
| 4 | 2.69 s | 1.68 ± 0.16 s | 116 ± 6 tok/s | 11.9 ± 0.1 tok/s | 8.1 ± 0.9 s | 1.08 GB |
| **2 (default on Arm)** | 2.68 s | 2.54 ± 0.19 s | 76 ± 1 tok/s | **14.5 ± 0.5 tok/s** | **7.8 ± 0.7 s** | 1.08 GB |
| 1 | 2.68 s | 4.52 ± 0.29 s | 43 ± 0 tok/s | 15.4 ± 0.3 tok/s | 9.5 ± 0.7 s | 1.08 GB |

**Arm tuning finding:** on the Pi 5, decoding is limited by memory bandwidth, so extra threads add synchronisation
cost. Decode is *faster* with 2 threads than with 4 (14.5–14.9 vs 11.9 tok/s), while prefill still benefits from more
threads. Two threads give the shortest full explanation, so ShieldEdge uses 2 threads on Arm by default
(`SHIELDEDGE_LLM_THREADS` overrides). The laptop decodes about 2.3× faster (34 tok/s).

**Other Pi measurements**
- **Detection latency per input:** URL 8.4 ms, SMS 5.6 ms, one network flow 10.9 ms. The Python process with all
  three detectors loaded uses 325 MB. The trained detector model files total about 13 MB.
- **Thermals:** 49.6 °C after the full benchmark, and the throttle flags stayed at 0x0 (never throttled), without
  a fan.
- **Offline proof** ([`offline_proof.txt`](results/raspberry-pi-5/offline_proof.txt)): Wi-Fi and Ethernet were down
  and `ping 8.8.8.8` failed. A full SMS analysis with a Llama explanation then ran with no sockets held by ShieldEdge
  or `llama_main`, and **0 packets** were captured by tcpdump on any interface.

Explanation quality on flagged real detector outputs, including 3 prompt-injection attempts: on the laptop
**20/21 (95%) passed validation** (re-run on 23 Dec 2026 with the Phase 2 code; the current network model also
flags two scan-like test flows that the earliest run saw as safe), and **17/19 (89%)** on the Pi in Phase 1,
where outputs differ slightly (Pi re-run due in January). On both devices, 0 raw
inputs leaked into the prompt and every injection attempt kept its SCAM/PHISHING verdict. Rejected outputs (naming "Amazon" for `amaz0n-offers.shop`, plus one empty list-style answer on the Pi) were
replaced by the template explanation (`results/prompt_eval_*.json`).

---

## Try it without any hardware: ShieldEdge Live

`./scripts/live.sh`, then open <http://localhost:8095>. A virtual Indian home: send the family a scam, first without
ShieldEdge and then with it, write your own scam, or take the ten-question Scam Drill, in English, Hindi or Hinglish.
The **real SMS detector runs inside the browser** (`live/detector.js`, no libraries): same score, verdict and reasons as
Python on 824 of 824 test messages. After the first visit it also opens and works with no internet, and the page is not
allowed to contact any other site. The hacked-TV alert and the blocked page are replays, and the page says so.

## Phase 2 additions (in progress)

Built and tested on the laptop so far; Raspberry Pi 5 runs and real-network validation follow.

| Feature | What it does | Measured |
|---|---|---|
| **Family phone check** (`--family`) | A page on the home Wi-Fi: anyone in the family pastes or shares an SMS, WhatsApp forward or link from their phone and gets the verdict, plain reasons and what to do in English, Hindi or Hinglish, with a call-1930 button. With `--live`, it also shows home Wi-Fi alerts (a device scanning others, remote-control ports) on every family phone. PIN-protected, nothing leaves the house. See [docs/FAMILY_CHECK.md](docs/FAMILY_CHECK.md) | 2–11 ms per message, 8 ms for a QR photo on the laptop (`scripts/benchmark_family.py`); share sheet needs HTTPS |
| **Live network guardian** (`--live`) | Packets from tcpdump (stdin, file, FIFO or interface) → flow meter → kNN verdicts as flows close | 13,619 packets/s end to end on the i5 laptop (`scripts/benchmark_flow.py`) |
| **Packet captures** (`--pcap`) | Builds CICFlowMeter-style flows from .pcap/.pcapng with no root access (`shieldedge/flow_meter.py`) | feature values unit-tested against hand-computed flows |
| **Scan / sweep detector** | Looks across flows per device: 15+ ports on one machine, or failed attempts to 15+ machines, in 60 s | catches planted scans; normal browsing (60 servers on 443) raises nothing |
| **Learn my network** (`--learn-baseline normal.pcap`) | Adds the user's own normal flows to the kNN reference set (thresholds unchanged, stored only on the device); used by `--live`, `--pcap` and the dashboard live feed | QUIC video sessions (rare in the 2017 training data) flagged 100% → 0% on held-out synthetic traffic, scan probes flagged as before; to be re-measured on a real home network |
| **Hindi and Hinglish advice** (`--lang`, dashboard switch) | Vetted translations of every detector signal and of the remediation playbook | Llama 3.2 1B was tested for Hindi/Hinglish and rejected: empty or repetitive text, and translations that reversed the safety advice |
| **Disguised SMS** | Unicode NFKC, invisible characters removed, look-alike digits mapped back (`bl0ck3d`) | zero-width disguised scams caught 67% → 100%, look-alikes 87% → 100%, no false alarms; held-out scores unchanged |
| **Hindi (Devanagari) scam rules** | Hindi pressure, reward, authority, request and payment phrases, plus Hindi bank-alert/OTP patterns that protect genuine messages | new held-out Hindi set (20 scams, 15 genuine, `data/curated/india_sms_hindi_test.csv`): scams flagged 60% → 95%, genuine false alarms 0% → 0%; AI-generated Indian set F1 0.895 → 0.900 (false alarms 13.7% → 14.1%; later rules brought them to 9.9%) |
| **Real Indian SMS kit** (`data/collection/`) | Consent form (EN + HI), anonymiser, contributor-split prepare script, evaluation; collected data is git-ignored | ready for collection |

## Quick start

### At home (Raspberry Pi 5): about 30 minutes, once
```bash
git clone https://github.com/harmank18/shieldedge.git && cd shieldedge
./scripts/setup_pi.sh                                   # packages, Python, the Llama runner
sudo timeout 600 tcpdump -i wlan0 -w normal.pcap && venv/bin/python shieldedge.py --learn-baseline normal.pcap && rm normal.pcap
sudo ./scripts/install_home_service.sh                  # starts at every boot; prints the address and household PIN
```
Then, on each family phone on the same Wi-Fi: open the printed address, enter the PIN, and choose **Add to Home
screen**. Step by step, with options such as making the Pi the Wi-Fi access point so it sees every device:
[docs/HOME_SETUP.md](docs/HOME_SETUP.md). What the family sees: [docs/FAMILY_CHECK.md](docs/FAMILY_CHECK.md).

### Developing and evaluating (laptop or Pi)
```bash
git clone https://github.com/harmank18/shieldedge.git && cd shieldedge
./setup.sh                      # venv + requirements (QR scanning also needs: sudo apt install libzbar0)
source venv/bin/activate
python -m pytest -q             # the full test suite
```

The trained detector models are in the repo. For the Llama step you also need `executorch/llama_main` and
`executorch/llama3_2_1b_int4.pte` (from `executorch/export_llama.sh`, see below). Without them, ShieldEdge
automatically uses the template explanation.

**Check one message, link or QR code**
```bash
python shieldedge.py --url "http://sbi-net-banking-update.xyz/login"          # streams the Llama explanation
python shieldedge.py --url "https://netbanking.hdfcbank.com/netbanking/"      # official domain → SAFE
python shieldedge.py --sms "Aapka SBI khata band ho jayega. Turant KYC update karo: http://sbi-kyc-help.xyz"
python shieldedge.py --sms "Rs.2,500.00 debited from A/c XX4521 to VPA zomato@icici. Not you? Call 18002586161 -HDFC Bank"
python shieldedge.py --sms "..." --lang hi                                    # explanation + steps in Hindi (or hinglish)
python shieldedge.py --qr path/to/qr.png                                      # decode a QR (links and UPI payment codes)
python shieldedge.py --url "..." --fast                                       # skip Llama (template only)
```

**Network**
```bash
python shieldedge.py --flows data/samples/demo_flows.csv                      # 20 real CIC-IDS-2017 flows
python shieldedge.py --pcap capture.pcap                                      # flows + scan alerts from a packet capture
python shieldedge.py --learn-baseline normal.pcap                             # learn this network's normal traffic once
sudo tcpdump -i wlan0 -U -w - | python shieldedge.py --live -                 # live guardian (+ DNS watch; --beacons experimental)
```

**Interfaces and tools**
```bash
python shieldedge.py --family            # family phone page on the home Wi-Fi (port 8090; add --live wlan0 for Wi-Fi alerts)
python shieldedge.py --web               # technical dashboard on 127.0.0.1:8080 (add --live SOURCE for live traffic)
python shieldedge.py --dashboard         # terminal dashboard
python shieldedge.py --serve             # REST API on 127.0.0.1:5050 (local only)
python shieldedge.py --alerts            # local audit log (hashes only); --mark-safe ID, --clear-logs
python shieldedge.py --benchmark         # detector latency on this device
./scripts/benchmark_device.sh            # every benchmark + prompt evaluation + tests, labelled with the device
```

### Web dashboard

`python shieldedge.py --web` starts a local dashboard. It is served by the device itself with no external
libraries or CDNs, so it works fully offline. It binds to 127.0.0.1; to watch the Pi's dashboard from a laptop, use
an SSH tunnel: `ssh -L 8080:localhost:8080 <pi>` and open http://localhost:8080.

- **Live feed and threat detail:** every item the detectors analyse, colour-coded. Click one to see its signals,
  stream the Llama 3.2 1B explanation from ExecuTorch (with TTFT and tok/s), and read the vetted playbook steps.
- **Labelled dataset replay** (`--no-replay` turns it off): real CIC-IDS-2017 Friday flows in a scripted scenario
  (normal → port scan → DDoS → botnet), plus held-out URLs and SMS never used in training, at 5 flows per second.
  Every replay item shows its dataset label and whether the verdict agrees, so mistakes are visible too.
  `data/build_dashboard_replay.py` rebuilds these files.
- **Network traffic chart:** flows and flagged flows per second over the last 2 minutes.
- **Try it:** analyse any link or SMS typed into the page. It is stored as a hash only.
- **On-device panel:** per-core CPU load, temperature, RAM, whether `llama_main` is running, and the number of
  external network connections held by the ShieldEdge process (0).
- **Model quality and audit log:** held-out metrics read from `results/`, plus mark-safe and clear-all-logs.

On the Raspberry Pi 5 the dashboard process uses about 336 MB. One explanation from the dashboard (SMS scam case)
took 2.7 s to load the model, 2.6 s to the first token, then 95 tokens at 13.3 tok/s, and passed the output
validator. Screenshot from the Pi (captured with live streaming off, so the feed is empty):
[docs/dashboard_pi5.png](docs/dashboard_pi5.png).

### Reproduce everything

```bash
python data/download_datasets.py           # Mitake URLs, UCI SMS, CIC-IDS-2017 (public datasets)
python models/train_url_classifier.py      # ~4 min on the laptop
python models/train_sms_classifier.py
python data/build_network_dataset.py && python models/train_network_detector.py
python models/evaluate_models.py           # → results/evaluation_results.csv, results/benchmarks.md
python scripts/benchmark_llm.py            # → results/llm_benchmark_<device>_<program>.json/.md
python scripts/prompt_eval.py              # → results/prompt_eval_<device>.json
pytest                                     # 211 tests
```

### Export Llama 3.2 1B-Instruct to ExecuTorch

Accept the Meta Llama 3.2 licence and place the original checkpoint in `models/Llama-3.2-1B-Instruct/original/`. Then run:

```bash
EXECUTORCH_DIR=~/executorch ./executorch/export_llama.sh        # INT4 8da4w + XNNPACK → executorch/llama3_2_1b_int4.pte
QUANT=bf16 EXECUTORCH_DIR=~/executorch ./executorch/export_llama.sh   # optional bf16 baseline
```

Build `llama_main` with `make llama-cpu` in the ExecuTorch v1.6.0 tree, and copy it and `libllama_runner.so` into
`executorch/`. On a Raspberry Pi, `scripts/setup_pi.sh` does this for you.

---

## Repository layout

```
shieldedge.py                 CLI entry point
shieldedge/
  url_detector.py             URL normalisation, 22 features, allowlist/brand rules, stacked model
  sms_detector.py             SMS model + link / transactional / Hinglish rules
  network_detector.py         CICFlowMeter CSV mapping, kNN novelty model, flow rules
  flow_meter.py               pcap/pcapng -> bidirectional flows with CICFlowMeter features (no root)
  scan_detector.py            per-device port-scan / network-sweep detection across flows
  live.py                     live guardian: pcap stream -> flows -> verdicts and scan alerts
  baseline.py                 learns the user's normal traffic into the flow model (stored locally)
  beacon.py                   experimental: new clockwork-regular connections from one device (--beacons)
  dns_watch.py                phishing domains looked up by devices at home (live mode)
  dns_shield.py               scam shield: the home's DNS server, blocks scam domains before they open
live/                        ShieldEdge Live: the virtual home, the browser detector and the Scam Drill
android/ShieldEdgeCompanion/  Android app: warns from SMS/WhatsApp notifications the moment a scam arrives (tested on an emulator)
  i18n.py                     vetted Hindi / Hinglish explanations and remediation steps
  family.py, family_web/      family phone check page (PIN, share target, QR photos, three languages)
  upi_qr.py                   UPI QR analysis: whom it pays, 'scan to receive' scams
  anonymise.py                removes personal data from collected SMS, keeps scam signals
  decision_engine.py          sanitised evidence, advisory trigger, uncertainty caveat
  prompt_constructor.py       Llama 3 chat prompt (evidence fenced as data, pre-filled reply opening)
  llama_runner.py             ExecuTorch llama_main bridge, streaming, output validation, fallback
  advisory_playbook.py        vetted remediation steps and template explanations
  sanitize.py, storage.py     input sanitising; hash-only SQLite log (mark safe / clear)
  qr_scanner.py, dashboard.py, api_server.py, device.py, ui_cli.py
models/                       train_*.py, evaluate_models.py, trained .joblib models (13 MB)
data/                         download_datasets.py, build_network_dataset.py, curated/ (India sets), samples/,
                              collection/ (consent form, template, prepare.py for team-collected SMS)
executorch/                   export_llama.sh (+ llama_main, .pte - not in git)
scripts/                      benchmark_llm.py, benchmark_flow.py, benchmark_family.py, prompt_eval.py, setup_pi.sh, copy_to_pi.sh,
                              benchmark_device.sh, offline_proof.sh
results/                      generated metrics and benchmarks (labelled by device)
docs/                         shieldedge_report.pdf (final report), technical_report.md (detailed notes),
                              PI_DEPLOYMENT.md, dashboard screenshot
demo/demo_script.md           2-minute demo video storyboard and commands
tests/                        pytest suite
```

## Data sources

| Data | Use | Notes |
|---|---|---|
| [Mitake/PhishingURLsANDBenignURLs](https://huggingface.co/datasets/Mitake/PhishingURLsANDBenignURLs) | URL train/val/test | 225k sampled (2:1 benign:phishing), deduplicated, split by registered domain |
| [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection) | SMS train/val/test | deduplicated before a stratified 80/20 split (15% of the 80% for validation) |
| [rasheq/scam-shield-sms](https://huggingface.co/datasets/rasheq/scam-shield-sms) (CC BY 4.0) | SMS train/val/test | real **IMC 2025 public smishing reports** (10,167 scams) and the **Mishra & Soni SMS phishing dataset** ([doi:10.17632/f45bkkt8pr.1](https://doi.org/10.17632/f45bkkt8pr.1)); its synthetic genuine-service messages are used for training only. Links and numbers are masked in the source |
| [Ridham115/indian-scam-sms-synthetic-audited](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited) (CC BY 4.0) | SMS train/val/test | **AI-generated**, partly audited Indian scam and look-alike genuine SMS in English, Hinglish, Hindi, Tamil, Telugu, Bengali and Marathi; split 40/20/40 |
| [CIC-IDS-2017](https://www.unb.ca/cic/datasets/ids-2017.html) via [bvk/CICIDS-2017](https://huggingface.co/datasets/bvk/CICIDS-2017) | network | Monday benign for training and thresholds, Friday for testing |
| `data/curated/` | India-specific | **Team-authored** SMS (separate train/test files) and a URL challenge set whose phishing rows are **synthetic**. See [data/curated/README.md](data/curated/README.md) |

## Limitations

- **URL:** lexical analysis only (no WHOIS, page content or blocklist, by design for offline use). At the "any
  warning" level, 4% of benign test URLs get at least SUSPICIOUS (0.8% get PHISHING). Phishing on
  reputable shared platforms and brand-new lookalike domains with clean structure can be missed. The official-domain
  allowlist covers 58 Indian brands, banks, utilities and government sites, plus every `.gov.in`, `.nic.in` and `.bank.in` address, and needs maintenance.
- **SMS:** Indian and code-mixed coverage comes mostly from **AI-generated** messages, tested on held-out messages
  from the same generator, so the 0.913 there is optimistic for real Indian SMS. Even so, 9.9% of those genuine
  look-alikes are flagged. More casual chats are flagged than before (2.2% on UCI), because modern "wrong number"
  scams imitate chat. Real Indian scam and genuine SMS collected with consent would be the most valuable addition.
- **What the home Pi can see:** as an ordinary device on the Wi-Fi it sees its own traffic and broadcasts, so
  it catches devices that scan the home network (the Pi is one of the targets) but not other devices' traffic
  to the internet (for example a camera beaconing out). `scripts/setup_access_point.sh` makes the Pi the home
  Wi-Fi access point so it sees every device ([docs/HOME_SETUP.md](docs/HOME_SETUP.md)); not yet tried on the Pi.
- **Network:** Phase 1 analysed pre-captured CICFlowMeter CSVs only. Phase 2 adds pcap and live capture and a
  per-device scan detector, tested so far on synthetic captures and the laptop, not yet on a real home network. The model
  is trained and tested on one testbed (CIC-IDS-2017); its 2.5% benign alarm rate and the botnet result (which uses
  the C2 port) need validation on other networks. This Hugging Face copy has no usable timestamps, so timing
  features (beaconing, per-second rates across flows) are not used.
- **Llama:** a 1B model's explanations are sometimes generic. The validator blocks invented contacts and links but
  cannot judge every phrasing. Remediation advice is therefore never generated by the model.
- **Benchmarks:** the Pi was powered by a USB-C phone charger rather than the official 27 W supply. No throttling
  was recorded, but numbers with the official supply and active cooler may differ slightly.

## Privacy, safety and legal notes

- **Offline:** no network calls during analysis. `scripts/offline_proof.sh` records a tcpdump capture during
  inference with the network disconnected.
- **Data minimisation:** the SQLite log stores a SHA-256 hash of each input, the verdict, the confidence and user
  feedback, never the SMS or URL text. `--clear-logs` deletes everything. The REST API listens on 127.0.0.1 only.
- **Advisory only:** ShieldEdge warns and never blocks. The user decides.
- **Network capture warning:** capturing traffic on networks you do not own or have written permission to monitor
  may be an offence under the **Information Technology Act, 2000 (Section 66 and related provisions)**. Only
  analyse traffic from your own network or the public CIC-IDS-2017 dataset.

## Team

| | |
|---|---|
| Team members | **Harman Kishnadwala** ([@harmank18](https://github.com/harmank18)), **Arnav Mohan Jabade**, **Aishan Prabahakar Nikam** |
| Faculty mentor | **Prof. Akshay Madan** |
| Institution | BITS Pilani, K K Birla Goa Campus |

Llama 3.2 is licensed under the Llama 3.2 Community License. ExecuTorch is BSD-licensed.
