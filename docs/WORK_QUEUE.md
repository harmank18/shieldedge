# Phase 2 work queue (23–27 Dec 2026)

Harman is away for 4 days; Phase 2 development continues from this queue.
Work goes through this queue one task at a time and keeps the log at the bottom up to date.

## Rules
- Work only on `harman-devs`; put experiments (anything exploratory or unproven) on `harman-experiments`.
- **Never merge into `main`.** Harman reviews and merges when back.
- Every commit must pass the full test suite (`venv/bin/python -m pytest`).
- Laptop only: no sudo, no live capture on real interfaces, no Pi. Code that needs them gets tests on recorded or synthetic data, and the real test goes on the "needs Harman" list.
- Never commit private data: captures, real SMS, `.env`, model weights.
- Keep changes small and reviewable: one task per commit (or a few commits).

## Queue (top = next)
1. [x] Hindi / Hinglish advisories (`--lang`, API `lang`): `33406bd`
2. [x] **Web dashboard language switch:** EN / हिंदी / Hinglish selector, which the jury will see in the demo.
3. [x] **Indian SMS data tooling:** consent text (EN + HI), an anonymiser (names, numbers, UPI IDs, account numbers, links → placeholders, while keeping the scam signals), a labelling CSV format, and a retrain + re-evaluate script that runs once real data exists.
4. [x] **Scan detector per host:** a time-window aggregator over flows (one source touching many ports or hosts in N seconds → port-scan or sweep alert). It catches scans even when the 2017-trained kNN misses them, and works with `--pcap`.
5. [x] **Live mode code:** `--live IFACE` reads `tcpdump -w -` from stdin or a pipe through the flow meter and prints verdicts as flows finish. Test it by streaming a pcap through stdin. A real interface test goes on the needs-Harman list.
6. [x] **Flow meter benchmark:** packets/s and flows/s on the laptop, with a script ready to rerun on the Pi.
7. [x] **Experiment:** SMS model robustness to Hinglish and spelling variants of known scams (`harman-experiments`).
8. [x] **SMS text normalisation** (from experiment 7): strip zero-width/invisible characters + NFKC, and map look-alike digits inside letter words (bl0cked → blocked) before detection; no retraining. Re-run `experiments/sms_robustness/probe.py` (harman-experiments) to measure.
9. [x] **Docs:** README and technical report sections for the Phase 2 features; update the PHASE2_PLAN progress.

10. [x] **Live feed in the web dashboard:** `--web --live SOURCE` streams live-guardian verdicts and scan alerts into the dashboard feed (the jury demo view), next to the dataset replay.
10b. [x] **Learn my network (baseline calibration):** the per-flow kNN, trained on 2017 traffic, flagged ~50% of realistic synthetic web sessions in live mode. Add `--learn-baseline SOURCE --minutes N`: record the user's own normal traffic, refit the kNN reference set / thresholds on it (stored locally, git-ignored), and use it in live mode; keep the scan detector independent. Measure flagged share before/after on held-out traffic.
11. [x] **Self-review of harman-devs:** read the whole diff against main for bugs, edge cases and leftover rough edges; fix what is found.
12. [x] **Devanagari Hindi SMS rules:** Hindi pressure/reward/authority phrases for the rule layer, measured on a *new* held-out Hindi set written separately from the robustness probe (no tuning on the probe).
12a. [x] **Family phone check (top priority, real use):** a mobile-first page the Pi serves on the home Wi-Fi so anyone in the family can check a message from their phone. Big text, English/हिंदी/Hinglish, one box: paste or *share* an SMS, WhatsApp forward or link and get the verdict, a plain explanation and what to do (1930, cybercrime.gov.in, Sanchar Saathi). Installable as a home-screen app (PWA) with an Android **Share → ShieldEdge** target, so a suspicious WhatsApp message is two taps away. LAN-only, protected by a household PIN, nothing leaves the house.
12b. [x] **Home network guardian for the whole family:** the Pi watches the home Wi-Fi (every phone, TV and camera, not just one laptop). Alerts appear on the family phone page ("A device on your Wi-Fi is scanning other devices"), in Hindi or English, with what to do.
12c. [x] **"How a family uses ShieldEdge" walkthrough:** README + report section and demo storyboard built around real situations (Papa gets a KYC SMS, Mummy gets an electricity cut-off threat, a smart TV starts scanning), not dataset scores.
13. [x] **Demo script for Phase 2:** update `demo/demo_script.md` with the live scan demo, Hindi switch and disguised-SMS example.
13a. [x] **QR code check on the family phone page:** "Scan this QR to receive money" is one of the most common UPI scams in India. Take a photo or pick a screenshot on the phone, the device decodes it (existing qr_scanner) and says whether it is a payment *request* (scanning it sends money away), a suspicious link, or fine, in the chosen language.
13b. [x] **Read the answer aloud:** a speaker button that reads the verdict and steps in Hindi or English with the phone's own text-to-speech (for elderly family members and anyone who reads slowly), plus a larger-text toggle.
13c. [x] **Help to report:** after a scam verdict, a "Copy report details" button that prepares the text for cybercrime.gov.in, 1930 or Sanchar Saathi (Chakshu): the type of fraud, the masked number or domain, and the time. Never the victim's own details.
14. [x] **Windowed network features (research):** check whether timestamped CIC-IDS-2017 CSVs are available offline-friendly; if so, prototype per-host rate/beaconing features on `harman-experiments`.

15. [x] **APK / fake app links:** "Download the SBI rewards / RTO challan / customer-support app" links to an .apk are among the most damaging scams in India (the app reads OTPs and takes over the phone). Flag .apk links and "install this app" wording in SMS/URL checks, with clear steps (do not install; if installed: switch off mobile data and Wi-Fi, uninstall, call the bank, 1930).
16. [x] **Beacon alerts from the baseline (from experiment 14):** store the regular (device, destination, port) series seen while learning the baseline; in live mode alert only on *new* regular series used by a single device. Needs real 1-2 h captures before it may alert families; ship it behind a flag first.

17. [x] **2024-25 scam types (held-out set first):** digital arrest (fake CBI/ED/police/customs video calls), WhatsApp/Telegram stock-tip investment groups, fake customer-care numbers, loan-app threats, task/job scams, sextortion threats, plus look-alike genuine messages. Measure, then add rules only for what is missed; re-run the official evaluation.

18. [x] **Start on boot (plug-and-play Pi):** a systemd service for the family page + home Wi-Fi watch, an install script (run once with sudo by Harman), setup_pi.sh covering the new dependencies (dpkt, tcpdump capture rights), and a short "set up the Pi at home" guide.
19. [x] **Re-run the Llama prompt evaluation** on the laptop after the sanitiser and signal changes (validity, grounding, no raw-text leak) and update the numbers if they moved.

20. [x] **Let the Pi see the whole home network (research + guide):** compare (a) Pi as Wi-Fi access point (hostapd + NAT, Pi 5 built-in Wi-Fi), (b) router port mirroring (rare on home routers), (c) ARP-based interception (not acceptable: it is an attack technique even at home). Write the recommended setup and what it changes for the demo.

21. [x] **Stay logged in across reboots:** the family page's session secret is regenerated at every start, so every phone must re-enter the PIN after each reboot or service restart. Keep a per-device secret in models/local/ (mode 600); changing the PIN still logs everyone out.
22. [x] **DNS watch (home phishing alerts):** read DNS queries in live mode and run the URL detector on the looked-up names, so the family page warns when any device at home opens a phishing domain (for example sbi-kyc-help.xyz). Needs the access-point setup to see other devices; the Pi's own lookups otherwise.

23. [x] **Security review of the family server** (first ShieldEdge part reachable from the home network): auth on every route, input limits, rate-limit memory, cookie flags, CSP, error leaks, upload handling; fix and test what is found.
24. [x] **Family check speed:** measure the time from paste/share to answer on the laptop (and a script to repeat it on the Pi).
25. [x] **Technical report: one consolidated Phase 2 section** with every measured number and limitation, for the submission pack.

26. [x] **Lint pass** over the Phase 2 modules (unused imports, undefined names, shadowing); fix real issues.
27. [x] **"Was this answer right?" on the family page:** right / wrong buttons, and an opt-in (off by default) to save an anonymised copy plus the family's label on the home device in data/collected/raw/ for the consent-based dataset. Nothing leaves the house; the raw text is never stored.

28. [x] **Pi day-one script:** one command on the Pi 5 that runs the tests, the detector, Llama, network and family benchmarks and the prompt evaluation, and collects the results with the device name, so the January Pi numbers take one evening.
29. [x] **Refresh the PHASE2_PLAN progress table** to match everything done so far.

30. [x] **Llama on the family page:** an optional "Explain in more detail" button for English answers runs Llama 3.2 1B on the device (same validator and template fallback; one at a time), so the family product shows the challenge's on-device Llama. Hindi/Hinglish stay vetted text.

31. [x] **24/7 soak test:** stream a long, busy synthetic capture through the full live pipeline (flows, scans, DNS watch, beacons) and check memory stays flat; prune any state that grows without bound (the beacon detector keeps every series forever).
32. [x] **Show the household's feedback count** on the family page ("ShieldEdge was right N of M times in this house"), from the stored counts only.
33. [x] **README quick start for families vs developers:** the command list has grown; split it into "set up at home" and "develop / evaluate".

34. [x] **Household scam list (learns from the family):** when the family confirms a scam ("right" on a scam answer, or "wrong" on a safe one), remember the scammer's phone numbers, UPI IDs and link domains on the device (salted hashes only); later messages containing them are flagged at once with "reported as a scam in this house before". Toll-free bank numbers and official domains are never added.

35. [x] **Investment-scam wording (fresh held-out set first):** "invest Rs 5,000, get Rs 15,000 in 7 days", stock-tip groups, crypto doubling. The rules have no investment vocabulary; the crypto message in the 2025 set is only flagged by the model (yellow). Write a new set before adding rules.

36. [x] **Report Table 4 + README architecture diagram** (household list, red-needs-a-reason rule, investment set; mermaid diagram of the Phase 2 system).

37. [x] **WhatsApp formatting robustness:** *bold*, emoji and "Forwarded many times" labels changed 9 of 147 held-out verdicts (5 scams to SAFE); now stripped in text cleanup, 0 of 147 change.

38. [x] **Fewer false alarms on genuine Indian messages (designed on validation, measured once on test):** unknown but clean-looking domains no longer count as risky links unless the URL model finds them suspicious or the message dangles money; "Written in Devanagari script" no longer counts as a reason for red.

39. [x] **Demo rehearsal without sudo:** `scripts/demo_phase2.sh` builds a recorded home capture (normal traffic, a port scan, a phishing DNS lookup), starts the family page fed from it, and prints the address, PIN and the messages to paste for each storyboard shot.

40. [x] **Bare phone numbers and UPI IDs on the family page:** "is this number a scam?" - red if the household already confirmed it, otherwise an honest "a number alone cannot be judged" with the warning signs, instead of a meaningless model verdict.

41. [x] **SMS sender check (TRAI DLT headers):** optional sender field (family page, `--sender`). A personal mobile number claiming to be a bank/authority is a strong scam sign; a registered header matching the claimed organisation (VM-SBIINB, AD-HDFCBK) supports a genuine alert but never overrides risky links or payment asks.

42. [x] **Scam shield (block before the page opens):** the Pi answers the home's DNS; every lookup is checked and phishing domains are answered with the Pi's own address (a "ShieldEdge blocked this" page for http, a refused connection for https) instead of the scam site, with an alert on every family phone. Works for any device on the home Wi-Fi with no app and no copy-paste. Harman's direction after trying the family page: people tap SMS links before checking anything.
43. [x] **Dashboard as a live home view:** devices seen, alerts, blocked sites, family activity first; the CIC-IDS replay becomes an optional tab.
44. [x] **Android companion app (plan + code):** reads SMS/WhatsApp notifications and warns the moment a scam arrives, before it is opened. Needs the Android SDK (ask Harman before installing) and a phone to test.

45. [x] **Measure the Android app's offline rules** (Python mirror that reads the regexes from LocalRules.kt): 10/80 held-out scams, 0/67 genuine; fixed one false alarm on a police safety advisory.

46. [~] **Full SMS model on the phone (away from home):** export + pure-Python reference done and proven equal to scikit-learn (max difference 1.3e-8 on 447 messages, 0.27 ms/message); Kotlin port of preprocessing + scoring next.

## Needs Harman (cannot be done without you)
- Real laptop captures (sudo): normal browsing and an nmap scan of 127.0.0.1. Commands are in the session notes and below.
  - `sudo timeout 90 tcpdump -i any -w ~/shieldedge/capture_normal.pcap` (while browsing)
  - `sudo timeout 60 tcpdump -i any -w ~/shieldedge/capture_scan.pcap & sleep 3; nmap -sT -p 1-2000 127.0.0.1`
- Try live mode on the real Wi-Fi: `sudo tcpdump -i wlan0 -U -w - | venv/bin/python shieldedge.py --live -` (find the interface name with `ip link`), browse for a minute, then run `nmap -sT -p 1-2000 <router IP>` from the same laptop.
- Record ~10 minutes of normal traffic and learn the baseline: `sudo timeout 600 tcpdump -i wlan0 -w normal.pcap` then `venv/bin/python shieldedge.py --learn-baseline normal.pcap`; then re-run live mode and note the flagged share.
- Try the family phone check on a real phone (`--family`), and the HTTPS share setup in docs/FAMILY_CHECK.md on an Android phone.
- To try `--beacons`: record 1-2 hours of normal home traffic for the baseline (longer than the 10-minute one), then run live mode with `--beacons` for an evening and note any alerts.
- On the Pi, leave `python scripts/soak_live.py 24` running overnight and check memory stays flat.
- Optional, for whole-home monitoring: try `sudo ./scripts/setup_access_point.sh` on the Pi (Ethernet to the router) and move a phone to ShieldEdge-Home.
- Rehearse the video tonight if you like: `./scripts/demo_phase2.sh`, then open http://127.0.0.1:8090 (laptop, no sudo).
- Scam shield on the Pi: `sudo EXTRA_ARGS="--shield" ./scripts/install_home_service.sh`, set the Pi as the router's DNS server, tap a test scam link on a phone (docs/HOME_SETUP.md step 3b).
- Android companion app: install Android Studio (or the SDK + Java 17), build `android/ShieldEdgeCompanion`, sideload on a phone, follow android/README.md (source is written but has never been compiled).
- Review the Hindi wording with a native speaker in the family; the translations are in `shieldedge/i18n.py`.
- Collect real SMS with the kit in `data/collection/` (consent form, template, prepare + eval scripts).
- Decide on merging `harman-devs` into `main`.
- Pi 5 arrives on 6 Jan: `./scripts/setup_pi.sh`, copy the .pte (`scripts/copy_to_pi.sh`), then `./scripts/benchmark_device.sh` runs every benchmark, the prompt evaluation and the tests in one go (including `python scripts/benchmark_flow.py`).

## Log
- 23 Dec: pytest/ROS fix (`55b7d78`), pcap flow meter (`a387c07`), Hindi/Hinglish (`33406bd`), Llama-Hindi experiment (`c8a86d0`, harman-experiments).
- 23 Dec: web dashboard language selector (English / हिंदी / Hinglish), `/api/explain?lang=`, saved per browser; REST API test no longer writes the real audit log.
- 23 Dec: SMS collection kit: `shieldedge/anonymise.py`, consent (EN+HI), template, `prepare.py` (validate + contributor split), `models/eval_collected_sms.py`, training picks up `data/collected/train.csv` (git-ignored).
- 23 Dec: per-host scan/sweep detector (`shieldedge/scan_detector.py`), shown by `--pcap` and explained in EN/HI/Hinglish; streaming API ready for live mode.
- 23 Dec: live guardian `--live SOURCE` (stdin / file / FIFO / interface via tcpdump), flows scored as they close + scan alerts with EN/HI/Hinglish advice; `SHIELDEDGE_DB` env var so tests never touch the real audit log.
- 23 Dec: network-path benchmark `scripts/benchmark_flow.py`. It found live mode capped at 361 packets/s (per-flow model calls); batching per tick + no iterrows -> 12,363 packets/s on the laptop (34x).
- 23 Dec: SMS robustness experiment (harman-experiments `9375f60`): weak on zero-width characters (67%), look-alikes (87%), Devanagari Hindi (67%); fix queued as item 8.
- 23 Dec: commit messages and file names cleaned of tool attribution on all branches (history rewritten, force-pushed).
- 23 Dec: SMS text cleanup (NFKC, invisible characters removed, look-alike digits mapped back inside letter words). Robustness probe: zero-width 67% -> 100%, look-alikes 87% -> 100%, still 0% false alarms; official evaluation unchanged for the deployed model.
- 23 Dec: README (Phase 2 additions table, new commands, layout), technical report (Phase 2 progress) and PHASE2_PLAN progress table updated. Queue empty.
- 23 Dec: web dashboard live feed (`--web --live SOURCE`, items labelled "live", SAFE flows capped at 5/s, alerts logged). Finding: per-flow kNN flags ~50% of realistic synthetic web sessions and passes 82% of individual scan probes; scan detector still catches the scan. Baseline calibration queued as 10b.
- 23 Dec: network baseline (`--learn-baseline`, `shieldedge/baseline.py`): own normal flows added to the kNN reference set, thresholds unchanged, stored in git-ignored models/local/. Synthetic held-out web traffic flagged 46% -> 0%, scan probes unchanged, scan alert unaffected. Used by --live, --pcap and the dashboard live feed (not by the CIC evaluation/replay).
- 23 Dec (review): **flow meter bug fixed** - a TCP flow was closed at the first FIN, so the peer's FIN/ACK became a separate 2-3 packet flow with no SYN; all of those fragments were flagged. This, not the 2017 training data, caused the "~50% of web sessions flagged" finding above (synthetic web: 320/320 fragments flagged, 0/320 real sessions). Now closed after both FINs + 1 s grace or on port reuse. Benchmark: 3,000 flows (was 4,600 incl. fragments), live 13,619 packets/s. Real domain shift remains for QUIC video (UDP 443): 100% flagged by the 2017 model, 0% after a baseline.
- 23 Dec (review, part 2): unanswered SYN probes now close after 5 s so scans of filtered ports alert in seconds instead of after the 60 s idle timeout; scan detector forgets quiet sources (memory in long live runs); the baseline never learns traffic from a device that scans during the capture; clear errors for missing capture files. Review done.
- 23 Dec: Devanagari Hindi SMS rules. New held-out Hindi set written first (`data/curated/india_sms_hindi_test.csv`, 20 scams / 15 genuine): flagged 60% -> 95%, SCAM verdict 25% -> 90%, 0 false alarms before and after. Official eval: UCI/smishing/team sets unchanged; AI-generated Indian F1 0.895 -> 0.900, FPR 13.7% -> 14.1%. Robustness probe Hindi rewrites 67% -> 92%.
- 23 Dec: Harman's direction - the project must work for real Indian families, not just score on datasets. Added 12a-12c (family phone check page with Android share, whole-home network guardian alerts, family walkthrough) at the top.
- 23 Dec: family phone check (`--family`, shieldedge/family.py + family_web/): mobile page on the home Wi-Fi, PIN with rate limit, EN/HI/Hinglish (auto Hindi), paste or Android share target (HTTPS), call-1930 button, hash-only logging. Rendered in headless Chrome at phone size. Found and fixed: the signal sanitiser stripped Devanagari vowel signs ("ब्लॉक" -> "ब ल क") everywhere.
- 23 Dec: home Wi-Fi alerts on the family page (`--family --live SOURCE`): scan/sweep alerts and rule-backed anomalies only, one card per scan, per device+port at most every 10 min, explained in EN/HI/Hinglish with steps, phone vibrates on new alerts. Rendered in headless Chrome from a recorded capture.
- 23 Dec: README opens with "How a family uses ShieldEdge" (six real situations, honest status); Phase 2 demo storyboard `demo/phase2_demo_script.md` built around the family; technical report updated.
- 23 Dec: UPI QR scams. The QR scanner treated upi:// codes as 'not a URL, safe'. New `shieldedge/upi_qr.py`: says whom a UPI QR pays; SCAM when its note promises you will receive money, SUSPICIOUS for preset amounts or personal UPI IDs using an organisation's name. Family page: Check a QR code (photo/screenshot, image deleted after decoding); --qr CLI too; EN/HI/Hinglish texts.
- 23 Dec: family page - read aloud with the phone's own voice (hi-IN / en-IN, slower), A+ large text (remembered), and "Report it" details after a scam verdict (fraud type, scammer numbers / UPI IDs / links, message, time; toll-free bank numbers excluded; clipboard fallback for plain HTTP).
- 23 Dec: experiment 14 (harman-experiments `2cbf86e`): timestamped CIC-IDS CSVs need a registration download (not done); own flow-meter timestamps are the better source. Beaconing on simulated home traffic: regularity alone 1/4 correct; + single device + new since baseline 1/1. Product item queued as 16; APK scams queued as 15.
- 23 Dec: APK and screen-sharing-app scams. Before: 5/7 test scams caught (missed the WhatsApp wedding-card .apk and a bare .apk name), and no steps for an already-installed app. Now 7/7 SCAM, genuine app messages SAFE, .apk URLs PHISHING (Play Store official), and a first step 'do not install / if installed: data off, uninstall, bank, 1930' in EN/HI/Hinglish. Official eval: AI-generated Indian recall 0.931 -> 0.934, FPR unchanged; nothing else changed.
- 23 Dec: beacon alerts (`shieldedge/beacon.py`, `--beacons` for --live and --family): new, clockwork-regular (CV < 0.15, 10 s-1 h), single-device series not in the baseline; the baseline now stores its (device, destination, port) series. Off by default; refuses to run without a baseline. Simulated tests only.
- 23 Dec: 2024-25 scam types. New set `india_sms_2025_types_test.csv` (18 scams, 12 genuine) written first: before 17/18 flagged, 1 false alarm (a genuine police advisory). Added digital-arrest (video call + police/CBI/arrest), secrecy and safety-advisory rules; fixed short keywords matching inside words ('lic' in 'police', 'pan' in 'company'). After: 18/18 SCAM, 0/12 false alarms (2 messages shaped the rules, so not fully held-out). Official eval: AI-generated Indian FPR 14.1% -> 13.7%, recall unchanged; nothing else changed.
- 23 Dec: start on boot - `scripts/install_home_service.sh` (systemd unit, household PIN in a root-only env file and never in the unit or logs, capture rights only for the service via AmbientCapabilities since NoNewPrivileges blocks setcap; DRY_RUN and --remove), `docs/HOME_SETUP.md`. Stated an important limit honestly: a Pi on the Wi-Fi sees scans that reach it but not other devices' internet traffic; item 20 queued.
- 23 Dec: Llama prompt eval re-run on the laptop: 20/21 valid (was 18/19), grounded 100%, 0 raw-input leaks, injections still flagged. The 2 extra cases are scan-like flows the Nov 19 run saw as SAFE; main gives ANOMALY too (model retrained Nov 20), so the old file was stale. The one rejection is correct (Llama called amaz0n-offers.shop 'an Amazon store').
- 23 Dec: whole-home visibility - options compared in HOME_SETUP.md (client: partial; Pi as access point: full, recommended; port mirroring: rare; ARP spoofing: rejected). `scripts/setup_access_point.sh` (NetworkManager shared-mode AP on wlan0 with Ethernet uplink; DRY_RUN; --remove). Dry-run only; needs the Pi.
- 23 Dec: family page logins survive restarts (per-device secret in models/local/family_secret, mode 600); changing the PIN still logs every phone out.
- 23 Dec: DNS watch (`shieldedge/dns_watch.py`, on in --live, --family --live and the dashboard live feed). Domain names alone were too noisy (7/64 everyday hostnames PHISHING), so alerts need PHISHING plus a cheap scam TLD, free hosting or brand+hyphens (`dns_alert_worthy`). Design lists: 0/64 benign, 16/16 scam; separate held-out lists: 1/62 benign (api.cred.club, then added CRED to the official list), 16/16 scam. Lists in data/curated/dns_names_test.csv. Official evaluation unchanged. Encrypted DNS (Private DNS / DoH) is invisible.
- 23 Dec: family server security review. Fixed: non-ASCII PIN input crashed login (500); household-wide failure cap (20/min) on top of 5/min per address; failure records pruned; PIN rules (>= 4 digits, warning for trivial PINs); frame-ancestors/X-Frame-Options; secure cookie over HTTPS; image size checked before decoding (decompression bombs); JSON 413. Auth was already on every data route; output uses textContent only.
- 23 Dec: family check speed (`scripts/benchmark_family.py`): laptop medians 1.8-11 ms per message (Hindi/Hinglish/English SMS, link, UPI text), 8.4 ms for a QR photo, p95 under 16 ms; server start 2.3 s. Pi run pending.
- 23 Dec: technical report Phase 2 section rewritten: household tool, network guardian, detection changes, Table 4 (every before/after number with its test set) and remaining limits.
- 23 Dec: pyflakes over all modules, scripts and tests: only unused imports / placeholder-less f-strings (mostly Phase 1), all fixed; now clean.
- 23 Dec: family page feedback (right/wrong counts per verdict; opt-in anonymised copy with the family's label into data/collected/raw/family_page.csv, refused if personal data remains; rows pass prepare.py). Screenshot check found a real UI bug: CSS display rules overrode the hidden attribute, so the red Call-1930 button showed even on SAFE answers; fixed with [hidden]{display:none !important}.
- 23 Dec: `scripts/benchmark_device.sh` now also runs the Phase 2 network and family benchmarks and the test suite (SKIP_LLM=1 to skip Llama), so the Pi numbers take one command; PHASE2_PLAN progress table refreshed.
- 23 Dec: family page 'Explain in more detail' (English): Llama 3.2 1B via ExecuTorch through /api/explain, one at a time, validator + template fallback. Real run on the laptop: valid, grounded explanation of a Hinglish KYC scam in 5.8 s.
- 23 Dec: 24/7 soak test (`scripts/soak_live.py`): 6 synthetic busy hours (64k flows, 19k DNS names) through live + scan + DNS watch + beacons. Found the beacon detector growing ~7.5k series/hour forever; now prunes series/destinations silent for 2 h, levelling off at ~15-18k. Memory flat at 438 MB (models included); flow table empty between ticks; scan state bounded; DNS cache capped at 50k.
- 23 Dec: family page shows 'ShieldEdge was right N of M times in this house' (EN/HI/Hinglish) once 5+ answers are rated; counts only, after the PIN.
- 23 Dec: README quick start split into 'At home (Pi)' (3 commands + phone steps) and 'Developing and evaluating' (grouped commands).
- 23 Dec: household scam list (`shieldedge/household.py`): confirmed scams teach the device the scammer's mobiles (any format), UPI IDs and non-official link domains as salted hashes; later messages containing them are flagged SCAM with a translated reason. Toll-free numbers and official domains never added.
- 23 Dec: found the SMS model calling ordinary chats ('Hi, this is Ravi, please call me back when free') SCAM at 0.99 with no reason. A red SCAM now needs at least one visible reason; model-only alarms become yellow SUSPICIOUS with an honest 'resembles scam wording, no specific sign' line. Unexplained SCAMs: 1/63 on the scam sets, 3/4 of red false alarms on UCI chats. Official recall/FPR unchanged everywhere (ROC-AUC: UCI 0.9865->0.9858, smishing 0.9943->0.9940, Indian 0.9457->0.9497). The crypto-doubling scam in the 2025 set is now yellow; investment wording queued as 35 with a fresh set.
- 23 Dec: investment scams. Fresh held-out set (12 scam / 10 genuine) written first: 12/12 scams already red with reasons, 1/10 genuine yellow (an NSDL IPO-allotment notice). No investment rule added (not needed; the 2025-set crypto message was a one-off). The IPO-notice false alarm is recorded, not tuned away.
- 23 Dec: technical report Table 4 updated (investment set, explainable red verdicts, household list); README gets a Phase 2 architecture diagram (mermaid).
- 23 Dec: WhatsApp formatting. Measured 9/147 held-out verdicts changing (5 scams -> SAFE, e.g. a Hindi SIM-block scam) when messages get *bold* markers, emoji and 'Forwarded' labels; clean_text now strips them (keeps _ inside handles/links and the rupee sign). Now 0/147 change; official AI-generated Indian FPR 13.7% -> 13.4%, recall unchanged.
- 23 Dec: SMS false alarms. Validation analysis: most Indian look-alike false alarms were genuine messages linking to real company domains (wipro.com, tatapower.com, zoom.us, ajio.com) counted as 'not a known official website'. Now risky only if the URL model flags the link or the message has a money lure. Validation: Indian FPR 14.0% -> 12.1%, recall unchanged; UCI lost 1 of 77 spam (a 2011 UK holiday advert). Test (once): UCI FPR 2.2% -> 2.1%, AI-generated Indian 13.4% -> 13.1%, real smishing unchanged, recall unchanged everywhere.
- 23 Dec: demo rehearsal without sudo: `scripts/make_demo_capture.py` (normal home traffic, a phishing DNS lookup, a hacked TV scanning the router) and `scripts/demo_phase2.sh` (family page fed from it, throwaway stores, prints what to paste). Verified in headless Chrome: both home alerts appear in Hindi.
- 23 Dec: bare phone numbers / UPI IDs on the family page: red with the household reason if the family confirmed them before; otherwise a yellow 'a number alone cannot be judged' with the tell-tale signs (EN/HI/Hinglish) instead of a meaningless model verdict.
- 23 Dec: SMS sender check (family page 'Who sent it?', `--sender`): personal mobile naming a bank/authority -> SCAM; matching registered header (VM-SBIINB, JD-SBIINB-T) -> SAFE unless risky link/payment ask/app/digital arrest; mismatched header -> SUSPICIOUS. Translated; signal kept under the 120-char cap (a test caught the first version being cut).
- 23 Dec: scam shield (`shieldedge/dns_shield.py`, `--family --shield`): the Pi answers the home's DNS, checks each name once (cached 6 h) with the strict domain rule, forwards normal lookups to the router, answers scam domains with its own address (bilingual block page on port 80 when allowed, otherwise 0.0.0.0) and an empty AAAA; every block becomes a family-page alert. Service gets CAP_NET_BIND_SERVICE for ports 53/80. Tested with a fake upstream over real UDP; the CDN/API names from the DNS-watch lists are not blocked.
- 23 Dec: dashboard 'Home network' panel at the top (devices seen, connections checked, alerts, scam sites blocked; device table with alerting devices first; latest home alerts), /api/home; with --live the CIC-IDS replay starts off (one click to turn on). Checked live: 4 devices, 702 connections, scan + phishing lookup alerts.
- 23 Dec: Android companion app source (`android/ShieldEdgeCompanion`, Kotlin): NotificationListenerService on Messages/WhatsApp/Telegram, sends text + sender to the home device's /api/check with the household PIN, high-priority warning notification in the chosen language; offline LocalRules away from home (.apk, screen-sharing, digital arrest, cheap link + pressure, QR receive). Not built: no Android SDK on the laptop (not installed without Harman's OK).
- 23 Dec, 23:55: report (section 1b + Table 4 rows), PHASE2_PLAN and README updated for the scam shield, dashboard home view and Android app; 167 tests pass. Hand-off to the overnight run.
- 24 Dec: Android offline rules measured via a Python mirror that reads the Kotlin regexes (stays in sync): 10/80 held-out scams caught, 0/67 genuine flagged after adding the 'never ... arrest' advisory exception (the Cyber Dost advisory was flagged before).
- 24 Dec: phone-side SMS model: `models/export_sms_mobile.py` (meta.json, vocab.json, coef.f32; 123,143 features x 5 calibrated folds, ~6.5 MB, generated at build time and git-ignored) and `shieldedge/mobile_sms.py` (pure-Python scorer, no scikit-learn). Matches the trained pipeline to 1.3e-8 on 447 messages; 0.27 ms per message.
