# Experiment: timing features at home, and beaconing detection

**Date:** 23 Dec 2026 · **Files:** `beacon.py` (prototype), `probe.py` (simulation), `results.json`

## Question
Phase 1 could not use timing across flows, because the Hugging Face copy of CIC-IDS-2017 we train on has no usable timestamps. Which timing features would actually help a home, and where would the data come from?

## Data sources
- **Original CIC-IDS-2017 "GeneratedLabelledFlows" CSVs (UNB):** these have timestamps and IPs, but they are a large download behind a registration form. Not downloaded; that needs Harman's OK. It would also only teach the 2017 testbed's timing.
- **Our own captures:** `shieldedge/flow_meter.py` (on `harman-devs`) gives every flow a timestamp and endpoints, both live and from pcaps. For a home device this is the more useful source, because "normal" is the home's own rhythm.

## Feature tried: beaconing
Malware on a camera or TV often contacts its controller at a steady interval. For each (device, destination, port) series the prototype computes the number of connections, the median gap, the gap's coefficient of variation (CV), the size variation, and how many home devices use that destination.

## Two hours of simulated home traffic
The simulation has 3 phones (browsing plus push keep-alives), a smart TV (telemetry exactly every 5 min, NTP), a laptop (browsing plus a 60 s sync client) and one infected camera (beacon every 60 s ±5%).

| Rule | Flagged | Correct |
|---|---|---|
| Regular (CV < 0.15, period 10 s–1 h, 8+ connections; NTP/DNS/mDNS/SSDP ignored) | 4 | 1 (the camera); false alarms: phone push, TV telemetry, laptop sync |
| + destination used by only one home device | 3 | 1; TV telemetry and laptop sync remain (benign software is clockwork too) |
| + **series is new since the learned baseline** (camera infected after hour 1) | **1** | **1** |

## Conclusion
- Regularity alone is a poor alarm. Phones, TVs and sync clients beacon all day.
- What separates an infection is **regular, one-device and new since the baseline**. ShieldEdge already learns a baseline (`--learn-baseline`), so the step that fits is to store the regular series seen in the baseline and alert on new ones. Queued as a product item on `harman-devs`.
- **Caveat:** this is synthetic. Real push keep-alives drift and real malware adds jitter (10–50%) on purpose. Before it alerts families, it must be measured on real home captures (Harman's ~10-minute normal capture is too short; this needs 1–2 hours).
