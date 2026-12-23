# Experiment: can Llama 3.2 1B write Hindi / Hinglish explanations?

**Date:** 23 Dec 2026 · **Device:** laptop (x86, i5-1235U) · **Model:** `llama3_2_1b_int4.pte` (same program as the Pi)
**Script:** `probe.py` · **Raw outputs:** `results_x86_64-i5-1235u.json`

## Tests
- **A. Explain:** the normal ShieldEdge prompt, plus "write your answer in Hindi / Hinglish", with the reply pre-filled in that language. Run on 4 real detector outputs (1 URL, 3 SMS).
- **B. Translate:** give Llama a correct English explanation and ask it only to translate it.

## Result: not usable, and sometimes unsafe
| Test | Hindi (Devanagari) | Hinglish |
|---|---|---|
| A. Explain | Correct script, mostly grammatical, but empty or circular ("this message is responsible for suspecting this message"), repeated 2–3 times | Repetitive, made-up words ("koshavon"), no meaningful content |
| B. Translate | Changed the meaning. In one run it said real electricity boards **do** ask you to call private numbers | Replied in Devanagari instead of Roman script; one output told the user to **"call the private phone number"** |

Two runs gave different text but the same failures. Our validator wasn't built for Hindi, and an output like the reversed advice above could slip through it.

## Decision
Hindi and Hinglish advisories use a **fixed, vetted translation layer** (`shieldedge/i18n.py`, on `harman-devs`):
- signal-by-signal translation tables;
- reviewed translations of the remediation playbook;
- any signal the tables don't know stays in English.

Llama keeps writing English explanations only, where the validator works.

## Worth retrying later
- Llama 3.2 **3B** on the Pi (needs an ExecuTorch export; we don't have the source tree on the laptop yet).
- A small Hindi LoRA or fine-tune of 1B, if time allows after the core build.
