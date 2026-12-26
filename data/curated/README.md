# Curated India-specific evaluation sets

These small sets complement the public benchmarks, which contain very little
Indian content. They are used to report a separate "India challenge set" score.
**They are not public benchmarks, and the numbers from them are indicative only.**

| File | Rows | What it is |
|---|---|---|
| `india_urls.csv` | 65 | `real_site`: real Indian websites that are *not* on ShieldEdge's official-domain allowlist (tests generalisation). `official_allowlisted`: real official bank/government URLs (these pass through the allowlist, so they only test the allowlist). `team_authored`: **synthetic** phishing URLs written by the team to mimic patterns from CERT-In advisories and news reports. They are not real captured phishing URLs. **Evaluation only, never used for training.** |
| `india_sms_train.csv` | see file | **Team-authored** Indian transactional (ham) and scam SMS used for training. |
| `india_sms_hindi_test.csv` | 35 | **Team-authored** Devanagari Hindi SMS (20 scams, 15 genuine, including real-looking bank alerts, OTPs and a genuine bill reminder). Written *before* the Hindi rules were added and never used to tune them. **Evaluation only.** |
| `india_sms_2025_types_test.csv` | 30 | **Team-authored** SMS of the 2024-25 scam types (digital arrest, stock-tip groups, fake customer care, loan apps, task jobs, sextortion, e-challan) and look-alike genuine messages (SIP, broker, EMI, a police advisory). Written before the digital-arrest and advisory rules; 2 of the messages then shaped those rules, so the post-rule score on this file is not fully held-out. **Evaluation only.** |
| `india_sms_investment_test.csv` | 22 | **Team-authored** investment scams (trading bots, doubling, stock-tip groups, pre-IPO, high-interest FD) and genuine investment notices (SIP, IPO allotment, dividend, FD maturity, broker, PPF, NPS, LIC). Written before any investment rule; result: 12/12 scams flagged (all red), 1/10 genuine flagged (an IPO allotment notice, yellow), so no rule was added. **Evaluation only.** |
| `india_sms_marathi_dev.csv` | 16 | **Machine-written** Marathi SMS (8 scams, 8 genuine) used to write the Marathi rules. Not checked by a native speaker. |
| `india_sms_marathi_test.csv` | 20 | **Machine-written** Marathi SMS (10 scams, 10 genuine), written before the rules were scored on it. One false alarm on the first run (a shared phone number) was then fixed, so the final score is not fully held-out. **Evaluation only.** |
| `india_sms_scripts_test.csv` | 45 | **Machine-written** SMS in nine languages whose letters the model cannot read (Gujarati, Tamil, Telugu, Kannada, Bengali, Punjabi, Malayalam, Odia, Urdu): 18 scams, 27 genuine. Written together with the rule, so it checks the rule, not field accuracy. **Evaluation only.** |
| `india_sms_test.csv` | see file | **Team-authored** Indian SMS written separately from the training file (different templates, senders and amounts). **Evaluation only.** |

Authors: the ShieldEdge team (Harman Kishnadwala, Arnav Mohan Jabade, Aishan Prabahakar Nikam).
