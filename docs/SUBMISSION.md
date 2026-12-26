# Phase 2 submission checklist (due 5 February 2027)

The organisers' detailed guidelines have not arrived (checked 26 Dec 2026). When they do, compare them with this list first.

| Deliverable | State on 26 Dec | Left to do |
|---|---|---|
| Source code | on `harman-devs`; a fresh clone installs in under a minute and passes all tests | merge into `main` (judges open `main`), tag `phase2-submission` |
| Working application | family page, scam shield, network guardian, Android app: tested on a laptop and an emulator | run on the Pi 5 and real phones |
| Report | `docs/phase2_report/`, draft PDF | replace every orange "Pending", then rebuild |
| Demo without hardware | ShieldEdge Live (`live/`, `./scripts/live.sh`): the real SMS detector in the browser, works offline | decide whether to publish it on GitHub Pages; try it on real phones |
| Demo video | rehearsal recorded (laptop and emulator, labelled as such) | record on the Pi with a real phone: `demo/phase2_demo_script.md` |

## When the Pi is here (from 6 January), in this order
1. `./scripts/setup_pi.sh`, then `./scripts/copy_to_pi.sh` from the laptop (the Llama file).
2. `./scripts/benchmark_device.sh`: every benchmark and the tests. Results land in `results/`.
3. `docs/HOME_SETUP.md` steps 2 to 3b: learn the home's normal traffic, start at boot, turn on the scam shield.
4. `./scripts/install_app_usb.sh http://<Pi address>:8090` for each phone. Send a fake scam by SMS and by WhatsApp, and tap its link.
5. `python scripts/soak_live.py 24` overnight; memory must stay flat.
6. Put the new numbers in `docs/phase2_report/shieldedge_phase2_report.tex` and `README.md`.

## Final checks (on the day before)
```bash
git clone https://github.com/harmank18/shieldedge.git check && cd check && ./setup.sh && venv/bin/python -m pytest
venv/bin/python shieldedge.py --sms "Your SBI account is blocked. Update KYC at http://sbi-kyc.top" --fast
grep -n 'pending{' docs/phase2_report/*.tex        # only the \newcommand line may be left
cd docs/phase2_report && pdflatex shieldedge_phase2_report.tex && pdflatex shieldedge_phase2_report.tex
```
- The report, README and video give the same numbers, each with the device it was measured on.
- No real SMS, phone numbers, captures or model weights in git: `git ls-files | grep -E "data/collected|\.pcap|\.pte|\.db"` prints nothing.
- The video's length matches the guidelines (Phase 1 allowed 2 minutes).
- Open every link in the form from a private browser window.
