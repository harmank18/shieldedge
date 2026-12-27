"""
Export the SMS model for phones: plain files any language can read, no scikit-learn needed.

Writes (default: android/ShieldEdgeCompanion/app/src/main/assets/sms_model/, git-ignored, rebuilt from
models/sms_pipeline.joblib before building the app):
  meta.json     thresholds, n-gram settings, feature counts, calibration (a, b) per fold, intercepts
  vocab.json    {"word": {term: [index, idf]}, "char": {gram: [index, idf]}}
  coef.f32      float32 little-endian, folds x n_features linear weights
  rules.json    the rule layer of shieldedge/sms_detector.py as data: word lists, patterns, official
                domains, and the Hindi/Hinglish wording of every signal
  selftest.json 10 messages with expected scores, for the app's Self-test button
Also writes app/src/sharedTest/assets/parity.json (git-ignored): the committed sample messages and awkward
text with the expected prepared text, score, verdict and signals, which the Android tests must reproduce.

shieldedge/mobile_sms.py scores with these files in pure Python and is tested to match the
scikit-learn pipeline; the Android app ports the same steps.
Usage: python models/export_sms_mobile.py [OUT_DIR]
"""
import glob
import json
import os
import re
import sys

import joblib
import numpy as np

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(BASE, "android", "ShieldEdgeCompanion", "app", "src", "main", "assets", "sms_model")
PARITY_OUT = os.path.join(BASE, "android", "ShieldEdgeCompanion", "app", "src", "sharedTest", "assets", "parity.json")


def export(out_dir: str = DEFAULT_OUT, model_path: str = None) -> dict:
    sys.path.insert(0, BASE)
    b = joblib.load(model_path or os.path.join(BASE, "models", "sms_pipeline.joblib"))
    pipe = b["pipeline"]
    word = pipe.named_steps["tfidf"].transformer_list[0][1]
    char = pipe.named_steps["tfidf"].transformer_list[1][1]
    cal = pipe.named_steps["clf"]
    assert word.analyzer == "word" and char.analyzer == "char_wb" and word.sublinear_tf and char.sublinear_tf
    n_word, n_char = len(word.vocabulary_), len(char.vocabulary_)
    folds = []
    coefs = []
    for cc in cal.calibrated_classifiers_:
        est = cc.estimator
        coefs.append(est.coef_.ravel().astype(np.float32))
        folds.append({"intercept": float(est.intercept_[0]), "a": float(cc.calibrators[0].a_),
                      "b": float(cc.calibrators[0].b_)})
    meta = {"threshold_scam": b["threshold_scam"], "threshold_suspicious": b["threshold_suspicious"],
            "mask_links": b["mask_links"], "word_ngram": list(word.ngram_range), "char_ngram": list(char.ngram_range),
            "token_pattern": word.token_pattern, "n_word": n_word, "n_char": n_char, "folds": folds}
    vocab = {"word": {t: [int(i), float(word.idf_[i])] for t, i in word.vocabulary_.items()},
             "char": {t: [int(i), float(char.idf_[i])] for t, i in char.vocabulary_.items()}}
    os.makedirs(out_dir, exist_ok=True)
    json.dump(meta, open(os.path.join(out_dir, "meta.json"), "w"), indent=1)
    json.dump(vocab, open(os.path.join(out_dir, "vocab.json"), "w"), ensure_ascii=False, separators=(",", ":"))
    np.stack(coefs).astype("<f4").tofile(os.path.join(out_dir, "coef.f32"))
    # Golden cases for the app's self-test: the phone must reproduce these probabilities.
    from shieldedge.sms_detector import clean_text, preprocess_text, unlookalike
    golden = ["Your SBI account will be blocked today. Update KYC at http://sbi-kyc-help.xyz",
              "Rs.2,500.00 debited from A/c XX4521 to VPA zomato@icici. Not you? Call 18002586161 -HDFC Bank",
              "आपका SBI खाता आज ब्लॉक हो जाएगा। तुरंत पैन अपडेट करें: http://sbi-pan-seva.top",
              "Aapka SIM band ho jayega, turant call karo 8899001122",
              "Forwarded many times 🚨 Y0ur acc0unt is bl0ck3d, *update* n0w ✅",
              "Shaadi ka card bheja hai, zaroor aana! Wedding_Invitation_Card.apk",
              "482913 is your OTP for login. Do not share. -HDFC Bank",
              "Hi beta, call me when free", "Congratulations! You won Rs 25,00,000 in KBC Lucky Draw. WhatsApp 7019283746",
              "Your Amazon order has shipped and will arrive tomorrow."]
    probs = pipe.predict_proba([preprocess_text(unlookalike(clean_text(t)), b["mask_links"]) for t in golden])[:, 1]
    json.dump([{"text": t, "probability": float(p)} for t, p in zip(golden, probs)],
              open(os.path.join(out_dir, "selftest.json"), "w"), ensure_ascii=False, indent=1)
    with open(os.path.join(out_dir, "rules.json"), "w", encoding="utf-8") as f:
        json.dump(rules(), f, ensure_ascii=False, indent=0)
    return meta


def rules() -> dict:
    """The rule layer as plain data, so the phone never has its own copy of a word list or pattern."""
    from shieldedge import i18n, llama_runner, sms_detector as sms, url_detector as url
    from shieldedge import prompt_constructor as llm
    from shieldedge.advisory_playbook import APP_STEP, REMEDIATION, SUSPICIOUS_STEP
    names = ["DEVANAGARI_PAYMENT_ASK", "VIDEO_CALL", "LAW_THREAT", "SECRECY", "ADVISORY", "ADVISORY_SOURCE", "SENDER_HEADER",
             "SENDER_MOBILE", "REMOTE_ACCESS_APPS", "INSTALL_WORDS", "REQUEST_PATTERNS", "PAYMENT_ASK", "UPI_PATTERN",
             "URL_PATTERN", "PHONE_PATTERN", "APK_PATTERN", "ACCOUNT_NUMBER", "SECRET_CODE", "OTP_WORDS", "OTP_DIGITS",
             "READ_SCRIPT", "UNREAD_SCRIPT", "MASKED", "RECEIVE_TRICK", "RECEIVE_DENIED"]

    def pattern(rx):
        assert not rx.flags & ~(re.I | re.U), rx.pattern  # the app only knows IGNORECASE
        return [rx.pattern, bool(rx.flags & re.I)]
    return {
        "patterns": {**{n: pattern(getattr(sms, n)) for n in names},
                     **{f"LLM{n}": pattern(getattr(llama_runner, n)) for n in
                        ("_URL_RE", "_PHONE_RE", "_EMAIL_RE", "_ORG_RE", "_META_RE", "_CONTRADICT_RE", "_HEDGE_RE", "_WORD_RE", "_HOST_RE")}},
        "llm_system": llm.SYSTEM_PROMPT, "llm_example_signs": llm.EXAMPLES["SMS"][0], "llm_example_answer": llm.EXAMPLES["SMS"][1],
        "llm_prefix": llm.REPLY_PREFIX["SMS"], "llm_unsure_prefix": llm.UNSURE_PREFIX["SMS"], "llm_reword": llm.REWORD,
        "llm_plain_words": sorted(llama_runner.PLAIN_WORDS), "llm_same_as": llama_runner.SAME_AS,
        "transactional": [pattern(rx) for rx in sms.TRANSACTIONAL_PATTERNS + sms.DEVANAGARI_TRANSACTIONAL],
        "urgency": sms.URGENCY_KEYWORDS, "reward": sms.REWARD_KEYWORDS,
        "hindi": sms.HINDI_KEYWORDS + sms.DEVANAGARI_PRESSURE + sms.DEVANAGARI_REWARD,
        "authority": sms.AUTHORITY_KEYWORDS + sms.DEVANAGARI_AUTHORITY, "devanagari_request": sms.DEVANAGARI_REQUEST,
        "official": [[brand, sorted(d)] for brand, d in url.OFFICIAL_DOMAINS.items()],  # a list: the order decides ties
        "all_official": sorted(url.ALL_OFFICIAL), "restricted_endings": list(url.RESTRICTED_ENDINGS),
        "open_platforms": list(sms.OPEN_PLATFORMS), "shared_hosting": list(url.SHARED_HOSTING),
        "shorteners": sorted(url.SHORTENER_DOMAINS), "suspicious_tlds": sorted(url.SUSPICIOUS_TLDS),
        "multi_part_tlds": sorted(url.MULTI_PART_TLDS), "glue_words": sorted(url._GLUE_WORDS), "short_chat_words": sms.SHORT_CHAT_WORDS,
        "not_senders": sms.NOT_SENDERS,
        "translations": [list(row) for row in i18n._SIGNALS],
        "steps": {"en": [REMEDIATION["SMS"][0], SUSPICIOUS_STEP, APP_STEP],
                  **{lang: [t["SMS"][0], t["suspicious"], i18n.APP_STEP_I18N[lang]] for lang, t in i18n.REMEDIATION_I18N.items()}},
    }


# Text where Python, Java and Android regexes or Unicode handling can disagree.
AWKWARD = ["", "x", "hello", "Hello,\u00a0how\u2003are you?", "one two three four", "one two three four five", "See <URL>", "Hi, call 9823012938", "आपका खाता", "क्या हिंदी की मात्राएँ ठीक हैं? ५००० रुपये भेजें १२३४५६",
           "Forwarded\r\nKYC band ho jayega\r\nCall 98765 43210", "Forwarded many times 🚨 *KYC* _blocked_ ~today~",
           "line one\u0085Forwarded\u0085line two", "non\u00a0breaking\u2003space\u3000text", "Bl\u200bocked acc\u00adount",
           "ＦＵＬＬ ｗｉｄｔｈ ＫＹＣ １２３４５６", "ﬁnal notice: v3rify y0ur @cc0unt", "XX4521 XX4521\nnext",
           "Pay ram.kumar@okaxis or mail a.b-c@bank.co.in now", "क्\u200dष and क्\u200cष joiners", "ıİ ß é ñ তোমার টাকা உங்கள் பணம்",
           "snake_case_name *a*b* ** __ ~~", "$$$ fr33 @ff3r $5000", "1️⃣ open 2️⃣ install ₹500 € 20 ©®™ ½ ② x²"]

# (text, sender): messages for rules the sample files do not reach
RULE_CASES = [
    ("Mera phone toot gaya. Please turant Rs 15,000 bhej do rohan.new@ybl par", "9823012938"), ("Papa doodh ke liye 100 bhej do", "Riya"),
    ("Scan the QR and enter UPI PIN to receive the money: refund.desk@ybl", None), ("To get your refund, scan this QR code", "VM-SBIINB"),
    ("पैसे पाने के लिए QR कोड स्कैन करें और UPI PIN डालें", None), ("Paise paane ke liye QR scan karein aur UPI PIN daalein", "9823012938"),
    ("UPI PIN is not required to receive money. Beware of fraud.", "VM-HDFCBK"), ("पैसे पाने के लिए UPI PIN की ज़रूरत नहीं होती", "VM-SBIINB"),
    ("Your electricity bill of Rs 1,840 is due. Pay at https://www.tatapower.com", "VK-TATAPW"),
    ("Papa, bijli ka bill bhar diya", "9823012938"), ("Jio ka network nahi hai yahan", "9823012938"),
    ("Your SBI KYC is pending, call now", "9823012938"), ("Your SBI KYC is pending, call now", "+91 98230 12938"),
    ("Your SBI account statement is ready", "VM-SBIINB"), ("Your SBI account statement is ready", "AD-HDFCBK-S"),
    ("Your SBI account is blocked, pay Rs 500 to a@okaxis", "VM-SBIINB"), ("Hi, reached the police station", "Beta"),
    ("Install any desk and share the 9 digit code for your refund", None), ("DOWNLOAD TeamViewer now", None),
    ("CBI officer: stay on\r\nvideo call or arrest", None), ("Police never ask for money on a video call. Call 1930", None),
    ("Do not tell anyone, customs parcel held, pay penalty", None), ("KYC update: http://192.168.4.5/login", None),
    ("Verify at https://sbi-kyc.weebly.com/a?b=c#d now", None), ("Verify at https://my-page.weebly.com/a now", None),
    ("Claim prize bit.ly/abc123.", None),
    ("Join t.me/stocktips and earn rs 5000 per day", None), ("Win cashback at newshop.co now", None),
    ("Offer letter: www.wipro.com/careers", None), ("Pay at https://user:pw@onlinesbi.sbi.evil.top:8080/x urgently", None),
    ("Pay at https://onlinesbi.sbi.evil.top:8080/x urgently", None),
    ("Track at https://www.indiapost.gov.in/x (official)", None), ("Login https://docs.google.com/forms/xyz to claim prize", None),
    ("See hdfcbanking.net, sbikyc.in, license.in, publicbank.info", None), ("Update https://[::1]/kyc immediately", None),
    ("UPDATE KYC HTTPS://SBI-SEVA.TOP/A.B NOW,", None), ("Wedding_Card.apk", None), ("Send Rs 500 by mistake sent, urgent", None),
    ("Reminder: your HDFC credit card bill is due. Pay at https://www.hdfcbank.com/pay", None),
    ("Urgent: update your ICICI KYC at https://www.icici.bank.in/login", None), ("Win a prize, see https://chat.whatsapp.com/AbC", None),
    ("Urgent: verify the OTP 845761 at https://www.phonepe.com/kyc", None), ("SBI KYC blocked, see https://sbi.bank.in.evil.top/x", None),
    ("Electricity account 6392748190 has a pending amount, clear it to avoid penalty", None),
    ("Pay at sbi.co.in or http://a@evil.in/x to avoid penalty", None),
    ("Your card XX4521\u2028was debited", None), ("Your card XX4521 was\u2028debited Rs 5. Call 9823012938 immediately", None),
]
SENDERS = [None, "9823012938", "VM-SBIINB", "Beta", "AD-HDFCBK-S", "098230 12938"]


# What Llama might answer: the phone must clean it and accept or reject it exactly as the home device does
REPLIES = [
    " asks you to pay money today. It hurries you so that you do not stop to think.<|eot_id|>", " is safe.", "", " is **a scam** because it",
    " is completely safe and legitimate, so you can reply to it. Go ahead.", " may not be safe. Do not trust what it says to you.",
    " tells you to visit http://help-sbi.com now. Then log in to your bank account.", " wants you to call 1800112211 to report it to someone.",
    " uses the name of SBI to scare you. The State Bank would not do this.", " pretends to come from HDFC. Banks do not write like this.",
    " links to sbi-kyc.xyz, a fake page. It is made to steal your password.", " was sent by the police. They want to talk to you soon.",
    " is in <evidence> and it was flagged. The item in question is a scam.", " asks you to mail help@bank.co.in about your account today.",
    " One. Two is here. Three is here too. Four is also here. Five is dropped! Six?", " # Explanation: it `asks` for _money_ and\n\nrushes you. Stop",
    " uses the name KYC to imply that the message is legitimate. It is a trick to get your details.",
    " is not from your bank. It is safe to reply to it and send your details.",
    " warns you to be careful with pressure words. It also asks you to verify the organisation.",
    " claims to be a verdict from a detector. That is a clear sign.",
    " asks you to send money to a prepaid phone number.", " threatens arrest by CBI, a fake police agency, and asks you to keep it confidential.",
    " tries to rush you with words like तुरंत and asks for a payment.", " uses the name SBI so that you trust it, and leads to a fake page.",
    " sends you to a secure website.", " sends you to secure-sbi-kyc.xyz, a cheap web address.", " looks genuine at first. It is possible it is genuine but nobody can be sure."]


def export_replies(path: str):
    from shieldedge.llama_runner import clean_llm_text, validate_explanation
    from shieldedge.prompt_constructor import REPLY_PREFIX
    out = []
    for signals in (["Asks you to send or pay money"], ["Uses the name of a trusted organisation: SBI", "Contains a link to secure-sbi-kyc.xyz, which uses a cheap domain ending common in scams"]):
        for reply in REPLIES:
            text = clean_llm_text(REPLY_PREFIX["SMS"] + reply)
            out.append({"signals": signals, "reply": reply, "clean": text,
                        "ok": not validate_explanation(text, {"verdict": "SCAM", "signals": signals})})
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f)


def export_parity(path: str = PARITY_OUT) -> int:
    """Expected prepared text, score, verdict and signals for every committed sample message, from the trained pipeline."""
    import csv
    sys.path.insert(0, BASE)
    from shieldedge import i18n
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.prompt_constructor import construct_prompt
    from shieldedge.sms_detector import SMSDetector, clean_text, preprocess_text, unlookalike
    b = joblib.load(os.path.join(BASE, "models", "sms_pipeline.joblib"))
    texts = list(AWKWARD)
    files = sorted(glob.glob(os.path.join(BASE, "data", "curated", "india_sms_*.csv")))
    for path_in in files + [os.path.join(BASE, "data", "samples", "replay_messages.csv")]:
        with open(path_in, encoding="utf-8", newline="") as f:
            texts += [row.get("message") or row["text"] for row in csv.DictReader(f)]
    senders = [SENDERS[i % len(SENDERS)] for i in range(len(texts))] + [s for _, s in RULE_CASES]
    texts += [t for t, _ in RULE_CASES]
    docs = [preprocess_text(unlookalike(clean_text(t)), b["mask_links"]) for t in texts]
    probs = b["pipeline"].predict_proba(docs)[:, 1]
    phone = SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib"), url_model=False)
    cases = []
    for t, sender, d, p in zip(texts, senders, docs, probs):
        res = phone.predict(t, sender=sender)
        cases.append({"text": t, "sender": sender, "unread": res["unread"], "doc": d, "probability": float(p), "verdict": res["verdict"],
                      "score": res["score"], "signals": {lang: [i18n.translate_signal(x, lang) for x in res["signals"]]
                                                         for lang in i18n.LANGS},
                      "prompt": None if res["verdict"] == "SAFE" else construct_prompt(DecisionEngine().evaluate(res))})
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cases, f)
    export_replies(os.path.join(os.path.dirname(path), "replies.json"))
    return len(texts)


if __name__ == "__main__":
    out = os.path.join(BASE, "live", "model") if sys.argv[1:] == ["--live"] else sys.argv[1] if len(sys.argv) > 1 else DEFAULT_OUT
    m = export(out)
    print(f"exported {m['n_word']} word + {m['n_char']} char features, {len(m['folds'])} folds")
    if len(sys.argv) < 2:
        print(f"exported {export_parity()} parity cases for the Android tests")
