# Llama on the phone, and explanations that stay with the facts (27 Dec 2026)

## 1. Llama 3.2 1B runs inside the Android app
The same `llama3_2_1b_int4.pte` that runs on the Raspberry Pi runs in the app through `org.pytorch:executorch-android` 1.7.0
(1.6.0, which exported the file, has no Android package). A scam warning gets an "Explain" button. The detector's reasons
show at once and Llama's own words follow.

| Android 15 **emulator on the i5 laptop** (not a phone, not Arm) | |
|---|---|
| Speed | about 30 tokens/s |
| First word / whole answer | 2.1-4.0 s / 2.8-7.5 s |
| Memory while answering | about 1.15 GB, given back afterwards |

**Still to measure on a real Arm phone.** The app never sends Llama the message, only the detector's reasons.
The normal family app is unchanged in size (3.5 MB) and has no Llama; `assembleLlama` builds the 15.7 MB version.

## 2. The old explanations were often wrong, and the old checks let them through
Read one by one on 24 held-out scams, about 7 of the old prompt's answers were right. Typical failures: "it claims to be a
verdict from a detector", "PAYTM, which is a known scammer". Two changes, on the home device and the phone alike:

- **Prompt:** plain warning signs and one worked example. The verdict and confidence are gone, because the model kept
  writing about them. When the detector is unsure, the opening words say so.
- **Check:** Llama may use only words from the detector's signs plus a short list of plain words. The parts of a web address
  do not count, after "This link is to the secure website..." was accepted for `secure-update-account.weebly.com`.
  Whatever fails is replaced by the detector's own reasons.

| 32 further held-out scam SMS, never used for tuning the prompt (`held_out_answers.txt`) | |
|---|---|
| Llama's answer shown | 16 |
| of those, right in our reading | 14 (2 loose: "a fake phone number", "tries to earn money from you") |
| Replaced by the detector's reasons | 16 |

The address rule and a few plain words were added after these 32 were first read, so treat the score as slightly
optimistic; one person graded them. Links and network alerts: 9 of 21 mixed cases were shown before the last word-list
change (`results/prompt_eval_x86_64-i5-1235u_warning_signs.json`).

**Tried and dropped:** a second attempt with only the two strongest signs rescued 6 of 26 rejected answers and doubled the wait.

**What it means:** a 1B model is a fair narrator and a poor witness. The detector decides and gives the reasons; Llama is
heard only when it adds no facts. The Pi timings in the report were taken with the old, longer answers: measure them again.
