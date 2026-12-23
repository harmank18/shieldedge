# Experiment: is the SMS detector robust to disguised scams?

**Date:** 23 Dec 2026 · **Model:** `models/sms_pipeline.joblib` (Phase 1) · **Script:** `probe.py` · **Raw:** `results.json`

The seeds are the 30 scam and 30 genuine team-authored Indian test SMS (`data/curated/india_sms_test.csv`, never used in training). Each one is disguised in ways seen in real smishing. There are also hand-written Hinglish and Hindi (Devanagari) rewrites of 12 scams. "Flagged" means SUSPICIOUS or SCAM.

| Disguise | Scams flagged | Verdict SCAM |
|---|---|---|
| none (original) | 100% | 90% |
| typos (letters swapped) | 97% | 90% |
| look-alike characters (`bl0ck3d`, `@ccount`) | **87%** | 73% |
| keywords split up (`b.l.o.c.k.e.d`, `K Y C`) | 100% | 93% |
| invisible zero-width spaces inside words | **67%** | 47% |
| links disguised (`hxxp://`, `x[.]top`, `x . top`) | 97% | 77% |
| ALL CAPS | 100% | 90% |
| Hinglish rewrite (Roman script) | 100% | 83% |
| Hindi rewrite (Devanagari) | **67%** | 42% |

Genuine messages with typos, zero-width spaces or in capitals: **0% false alarms**.

## What it means
1. **Zero-width characters are the biggest easy gap.** They are invisible to the reader but split the words the model knows. Fix: remove zero-width and other invisible characters, and normalise Unicode (NFKC), before the detector sees the text. This needs no retraining.
2. **Look-alike characters:** map digits used as letters back (0→o, 1→i/l, 3→e, @→a) inside words that are otherwise letters, for the model's view only. Leave real numbers like `5G` and `XX4521` alone.
3. **Devanagari Hindi is weak:** 4 of 12 were missed (electricity cut-off, lucky draw, DoT block, task job), because the training data has very little real Hindi. This is the main argument for the SMS collection kit (`data/collection/` on `harman-devs`). Getting Hindi and Hinglish scams from family members matters most.
4. Hinglish, typos and split keywords are already handled well.

Fixes 1 and 2 are queued on `harman-devs`. Re-run `probe.py` afterwards to measure the gain.
