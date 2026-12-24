"""
Export the SMS model for phones: plain files any language can read, no scikit-learn needed.

Writes (default: android/ShieldEdgeCompanion/app/src/main/assets/sms_model/, git-ignored, rebuilt from
models/sms_pipeline.joblib before building the app):
  meta.json     thresholds, n-gram settings, feature counts, calibration (a, b) per fold, intercepts
  vocab.json    {"word": {term: [index, idf]}, "char": {gram: [index, idf]}}
  coef.f32      float32 little-endian, folds x n_features linear weights
  selftest.json 10 messages with expected scores, for the app's Self-test button
Also writes app/src/sharedTest/assets/parity.json (git-ignored): the committed sample messages and awkward
text with the expected prepared text and score, which the Android project's tests must reproduce.

shieldedge/mobile_sms.py scores with these files in pure Python and is tested to match the
scikit-learn pipeline; the Android app ports the same steps.
Usage: python models/export_sms_mobile.py [OUT_DIR]
"""
import glob
import json
import os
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
    return meta


# Text where Python, Java and Android regexes or Unicode handling can disagree.
AWKWARD = ["", "x", "आपका खाता", "क्या हिंदी की मात्राएँ ठीक हैं? ५००० रुपये भेजें १२३४५६",
           "Forwarded\r\nKYC band ho jayega\r\nCall 98765 43210", "Forwarded many times 🚨 *KYC* _blocked_ ~today~",
           "line one\u0085Forwarded\u0085line two", "non\u00a0breaking\u2003space\u3000text", "Bl\u200bocked acc\u00adount",
           "ＦＵＬＬ ｗｉｄｔｈ ＫＹＣ １２３４５６", "ﬁnal notice: v3rify y0ur @cc0unt", "XX4521 XX4521\nnext",
           "Pay ram.kumar@okaxis or mail a.b-c@bank.co.in now", "क्\u200dष and क्\u200cष joiners", "ıİ ß é ñ তোমার টাকা உங்கள் பணம்",
           "snake_case_name *a*b* ** __ ~~", "$$$ fr33 @ff3r $5000", "1️⃣ open 2️⃣ install ₹500 € 20 ©®™ ½ ② x²"]


def export_parity(path: str = PARITY_OUT) -> int:
    """Expected prepared text and score for every committed sample message, from the trained pipeline."""
    import csv
    sys.path.insert(0, BASE)
    from shieldedge.sms_detector import clean_text, preprocess_text, unlookalike
    b = joblib.load(os.path.join(BASE, "models", "sms_pipeline.joblib"))
    texts = list(AWKWARD)
    files = sorted(glob.glob(os.path.join(BASE, "data", "curated", "india_sms_*.csv")))
    for path_in in files + [os.path.join(BASE, "data", "samples", "replay_messages.csv")]:
        with open(path_in, encoding="utf-8", newline="") as f:
            texts += [row.get("message") or row["text"] for row in csv.DictReader(f)]
    docs = [preprocess_text(unlookalike(clean_text(t)), b["mask_links"]) for t in texts]
    probs = b["pipeline"].predict_proba(docs)[:, 1]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump([{"text": t, "doc": d, "probability": float(p)} for t, d, p in zip(texts, docs, probs)], f)
    return len(texts)


if __name__ == "__main__":
    m = export(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_OUT)
    print(f"exported {m['n_word']} word + {m['n_char']} char features, {len(m['folds'])} folds")
    if len(sys.argv) < 2:
        print(f"exported {export_parity()} parity cases for the Android tests")
