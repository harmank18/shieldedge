#!/usr/bin/env bash
# ==============================================================================
# Rehearse (or record) the Phase 2 family demo on a laptop: no sudo, no real network needed.
#   ./scripts/demo_phase2.sh            # family page on http://127.0.0.1:8090 (PIN 482193)
#   PORT=8091 PIN=246810 ./scripts/demo_phase2.sh
# It builds a recorded home capture (normal traffic, a phishing lookup, a hacked TV scanning the
# router), starts the family page with the home Wi-Fi watch reading it, and prints what to paste.
# Uses a throwaway audit log, feedback store, household list and family timeline, so the real ones stay untouched.
# On the Pi, use the real thing instead: docs/HOME_SETUP.md and demo/phase2_demo_script.md.
# ==============================================================================
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
PORT="${PORT:-8090}"
PIN="${PIN:-482193}"
DNS_PORT="${DNS_PORT:-10053}"
TMP="$(mktemp -d)"
venv/bin/python scripts/make_demo_capture.py "$TMP/demo_home.pcap"
export SHIELDEDGE_DB="$TMP/alerts.db" SHIELDEDGE_HOUSEHOLD="$TMP/household.json" \
       SHIELDEDGE_COLLECT_DIR="$TMP/collected" SHIELDEDGE_BASELINE="$TMP/no_baseline.joblib" \
       SHIELDEDGE_FAMILY_STATE="$TMP/family_state"
cat <<MSG

Open http://127.0.0.1:$PORT  (PIN $PIN on other devices; on this laptop no PIN is asked)
The Home tab shows the status, this week's numbers and what ShieldEdge stopped (the phishing
lookup and the TV scanning the router). "Check a message" is the second tab.
Paste these, one at a time (storyboard: demo/phase2_demo_script.md):
  1. आपका SBI खाता आज ब्लॉक हो जाएगा। तुरंत पैन अपडेट करें: http://sbi-pan-seva.top
  2. Your electricity will be disconnected tonight. Call electricity officer 9823012938 immediately
  3. Rs.2,500.00 debited from A/c XX4521 to VPA zomato@icici. Not you? Call 18002586161 -HDFC Bank
  4. Forwarded many times 🚨 Aapka *SIM* card band ho jayega 👉 turant call karo 8899001122
  5. Shaadi ka card bheja hai, zaroor aana! Wedding_Invitation_Card.apk
  6. upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Desk&am=4999&tn=Receive%20your%20refund&cu=INR
Scam shield, as if someone tapped a scam link (then look at the Home tab):
  dig +short -p $DNS_PORT @127.0.0.1 hdfc-kyc-update.top     # answered with this device's address: blocked
Android app: with a phone or emulator on this laptop, use the address http://10.0.2.2:$PORT (emulator).

Then press "Yes, right" on message 2 and paste: Hi, please call me back on 98230 12938
(the household list now recognises the number). Ctrl+C to stop.
MSG
exec venv/bin/python shieldedge.py --family --live "$TMP/demo_home.pcap" --host 127.0.0.1 --port "$PORT" --pin "$PIN" \
  --shield --shield-port "$DNS_PORT"
