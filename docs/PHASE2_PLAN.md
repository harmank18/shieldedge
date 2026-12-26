# ShieldEdge: Phase 2 (PoC Development) Plan

**Bharat AI-SoC Challenge 2026–27 · PS3 · written 22 Dec 2026**

## Key facts

| Item | Value |
|---|---|
| Phase 1 | Submitted 25 Nov 2026; shortlisted for Phase 2. The Phase 1 state is tagged `phase1-submission` |
| Phase 2 deliverable | "Working Proof of Concept (PoC) based on the proposed solution" |
| Phase 2 deadline | **5 February 2027** |
| Finals | 15–16 February 2027, live virtual demo and jury Q&A |
| Detailed guidelines / evaluation criteria | **Not yet received**; the organisers will send them separately. Re-check scope when they arrive |
| Contacts | tech-queries@armbharatchallenge.com ("PS3" in the subject), support@armbharatchallenge.com |

The deliverable list on the challenge page has not changed: source code on GitHub, a working application, a demo
video and a technical report, submitted through the challenge form.

## Where Phase 1 left off

- Three offline detectors: URL (F1 0.944, FPR 4.0%), SMS (F1 0.961 on real 2022–25 smishing), network flows
  (kNN novelty, F1 0.980 on CIC-IDS-2017 Friday).
- Llama 3.2 1B-Instruct INT4 through ExecuTorch on a Raspberry Pi 5: 7.8 s per explanation, 14.5 tok/s,
  1.08 GB peak RAM. Llama explains only; it never decides the verdict.
- Command line, offline web dashboard, local REST API, QR scanner, hash-only log, 45 tests, offline proof (0 packets).

## Phase 2 scope

The jury will judge the PoC against the proposed solution, so we finish what the Phase 1 report listed as Phase 2
work before adding anything new.

**Must do**
1. **Live network guardian on the Pi.** Permission-scoped live capture on our own network, windowed flow features
   (rates, beaconing), and a retrain on the original timestamped CIC-IDS-2017 CSVs. Demo: a port scan or flood from
   a laptop on our own network, detected live on the dashboard.
2. **Real Indian SMS test and training set.** Collect real scam and genuine SMS with consent, anonymise them,
   retrain, and re-evaluate. This targets the 13.7% false-alarm rate on Indian look-alikes.
3. **Submission pack.** Updated report, demo video and README, with every number re-measured.

**Should do**
- Explanations in Hindi/Hinglish (with the validator extended to match).
- Faster or better Llama: QAT/SpinQuant INT4 checkpoints, an evaluation of Llama 3.2 3B, thread pinning.
- Re-benchmark on the Pi with the official 27 W supply and active cooler.

**Stretch (decide after a 2–3 day test)**
- Android front-end: run our `.pte` in the ExecuTorch Llama Android demo app first, then decide whether to port
  the detectors (for example sklearn → ONNX) and add a share-intent for links and SMS.
- Text-to-speech output.

## Progress (as of 23 Dec 2026, 11 pm, branch `harman-devs`)

**Newer than this table:** the Android app is built and tested on an emulator, the report and a rehearsal video are drafted. See [SUBMISSION.md](SUBMISSION.md).

| Scope item | Status |
|---|---|
| **Live network guardian** | **Built and tested on the laptop:** pcap flow meter, `--pcap`, `--live` (13.6k packets/s), per-device scan/sweep detector, "learn my network" baseline, DNS watch for phishing domains, experimental beacon alerts, dashboard live feed, start-at-boot service and access-point setup. **To do:** a real home network and the Pi (6 Jan). Windowed CIC-IDS features were dropped in favour of the home's own baseline (see harman-experiments). |
| **Real Indian SMS** | **Kit ready** (`data/collection/`), and the family page can now add anonymised, labelled rows with consent. **To do:** collect from 6+ contributors, retrain, re-evaluate. |
| **Submission pack** | README opens with how a family uses it; the technical report has a consolidated Phase 2 section (Table 4); a Phase 2 demo storyboard exists. **To do:** Pi numbers (`scripts/benchmark_device.sh`), video, final report PDF. |
| **Hindi/Hinglish** | **Done:** vetted text everywhere (CLI, dashboard, family page), plus Devanagari scam rules (60% to 95% on a held-out set). Llama 1B was rejected for Hindi. **To do:** a native-speaker check of the wording. |
| **New since the plan: the family phone check** | **Done:** phone page on the home Wi-Fi with share target, QR/UPI checks, read-aloud, large text, report details, "was this right?" feedback and home Wi-Fi alerts. Security-reviewed. |
| **New since the plan: protection without copy-paste** | **Done on the laptop:** scam shield (the Pi as the home's DNS, blocks scam links before they open), dashboard home view. **Source written:** Android companion app that warns on SMS/WhatsApp arrival, with the full SMS model on the phone for when it is away from home (needs the Android SDK to build; a self-test checks the port). |
| **New since the plan: more scam types** | **Done:** disguised text, .apk / screen-sharing apps, digital arrest, UPI "scan to receive" QR codes. |
| Faster/better Llama, Android app, TTS | Not started (need the Pi or the ExecuTorch source tree). The family page's read-aloud uses the phone's own voice in place of TTS. |

Details and the running log are in `docs/WORK_QUEUE.md`.

## Timeline

| Dates | Focus |
|---|---|
| 23–29 Dec | Setup and quick tests: live capture prototype, Android test, SMS consent form and collection starts |
| 30 Dec–5 Jan | Light week (possible VLSID demo in Bangalore) |
| 6–19 Jan | Core build: live guardian, SMS retrain, Hindi explanations |
| 20–26 Jan | Integration, re-run all evaluations and Pi benchmarks |
| 27 Jan–2 Feb | Report, video, README; freeze the code |
| 3–5 Feb | Buffer, then submit through the form |
| 6–14 Feb | Finals demo rehearsal and jury Q&A preparation |

## Roles (to assign at the team call)

| Role | Owns |
|---|---|
| ML and data | Indian SMS collection and retrain, network retrain on timestamped data, evaluation numbers |
| Llama and edge | Android test, faster checkpoints, Hindi explanations, Pi benchmarks |
| Security and engineering | Live capture, dashboard, README, report and video |

Everyone must still be able to answer in the Q&A: why does Llama only explain, and how do we know the numbers are real?

## Working rules (same as Phase 1)

- Never report a number that was not measured; label every number with the device that produced it.
- Mark synthetic data as synthetic everywhere.
- Keep train, validation and test data separate; check for leakage before reporting.
- Never put raw SMS or URL text into the Llama prompt; keep the template fallback working.
- Only capture traffic on networks we own or have written permission to monitor (IT Act, 2000).
- Work on personal branches, merge small steps into `main`, and keep `main` runnable.

## First steps

- [ ] Team leader forwards every organiser email to all three members, especially the Phase 2 guidelines
- [ ] Hardware check: Pi 5 location, official supply and cooler, an Arm Android phone, `llama_main` still runs
- [ ] 30-minute team call: confirm scope and assign roles
- [ ] Mark unavailable dates (VLSID, Kratos trip, semester start) in the timeline
- [ ] If no guidelines arrive by about 5 Jan, ask tech-queries about video length, report template and criteria
