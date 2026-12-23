# Collecting real Indian SMS (Phase 2)

ShieldEdge's SMS model has seen little **real** Indian traffic: the Indian sets are mostly AI-generated or team-written. This folder is the kit for collecting real messages from friends and family, with their consent, without putting anyone's personal data at risk.

**Easiest source: the family page.** With the family's consent ticked, every "was this right?" answer on the family phone page adds an anonymised, labelled row to `data/collected/raw/family_page.csv` (see `docs/FAMILY_CHECK.md`). Messages from friends and relatives can still be added by hand, as below.

## Steps
1. **Consent first.** Go through `CONSENT.md` (English + Hindi) with each person and give them a contributor code (C01, C02, …). Keep the signed or recorded consent off GitHub.
2. **Copy messages** into a CSV with the columns of `template.csv` and save it under `data/collected/raw/` (for example `data/collected/raw/C01.csv`). Delete the two example rows. **`data/collected/` is git-ignored: never move these files elsewhere in the repo.**
3. Optionally list family names that appear in the messages in `data/collected/names.txt`, one per line, so they are removed too.
4. Run `python data/collection/prepare.py`. It:
   - anonymises every message (`shieldedge/anonymise.py`): names, mobiles, account numbers, UPI IDs, OTPs, PAN, Aadhaar, e-mails, link paths → placeholders. It **keeps** the scam signals: domains, UPI bank handles, amounts, toll-free numbers and wording;
   - refuses rows that still look personal, or that have a bad label or field, and writes them to `needs_review.csv` with the reason;
   - splits by **contributor** into `train.csv` and `test.csv`, so nobody's messages are in both.
5. **Read `anonymised.csv` once by eye.** Devanagari names and unusual formats are not caught automatically.
6. Score the current model: `python models/eval_collected_sms.py` → `results/sms_collected_eval.json` (aggregate numbers only).
7. Retrain with the new data: `python models/train_sms_classifier.py` picks up `data/collected/train.csv` automatically and holds `test.csv` out. Then run step 6 again and compare.

## Columns
| Column | Values |
|---|---|
| `message` | the SMS text (raw is fine, `prepare.py` anonymises it) |
| `label` | `scam` or `ham` (anything genuine, including promotions) |
| `category` | `bank_alert`, `otp`, `delivery`, `kyc`, `bill_threat`, `lottery_reward`, `job_task`, `loan`, `refund_wrong_payment`, `govt_police`, `telecom`, `promo`, `personal`, `other` |
| `language` | `en`, `hinglish`, `hi`, `mixed`, `other` |
| `contributor` | the person's code, for example `C01` |
| `received` | `YYYY-MM` (month is enough) |
| `notes` | anything useful (for example "sender ID was VM-SBIINB") |

**What to aim for:** at least 150 scam and 150 genuine messages from 6 or more contributors, especially Hinglish and Hindi, bank alerts and OTPs (false alarms on these hurt most), and recent scam types (task jobs, "wrong payment" refunds, electricity cut-offs, fake police).
