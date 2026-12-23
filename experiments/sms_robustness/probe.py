"""
How robust is the ShieldEdge SMS detector to the ways real scammers disguise messages?

Seeds: the 30 scam and 30 genuine team-authored Indian test SMS (data/curated/india_sms_test.csv,
never used in training). Each is perturbed in ways seen in real smishing:
  typos           - adjacent letters swapped in ~20% of longer words
  homoglyphs      - o->0, i->1, a->@, e->3 in ~35% of words (beating keyword filters)
  split_keywords  - scam keywords written with dots/spaces: b.l.o.c.k.e.d, K Y C
  zero_width      - invisible zero-width spaces inside words (copy-paste evasion)
  url_obfuscated  - links defanged or broken up: hxxp://, x[.]top, "x . top"
  all_caps        - whole message upper-case
plus hand-written Hinglish (Roman) and Hindi (Devanagari) rewrites of 12 scam seeds.
Genuine messages get the same typo / caps / zero-width treatment to measure false alarms.

Usage (repo root, any branch with models/sms_pipeline.joblib):
    python experiments/sms_robustness/probe.py   -> experiments/sms_robustness/results.json
"""
import json, os, random, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT); os.chdir(ROOT)
import pandas as pd  # noqa: E402
from shieldedge.sms_detector import SMSDetector  # noqa: E402

KEYWORDS = ["blocked", "block", "kyc", "verify", "update", "prize", "lucky", "refund", "otp", "urgent", "immediately",
            "suspended", "disconnected", "account", "aadhaar", "pan", "winner", "claim", "expire", "hold"]
URL_RE = re.compile(r"(https?://)?([a-z0-9\-]+(?:\.[a-z0-9\-]+)*)\.([a-z]{2,8})(/\S*)?", re.I)

HINGLISH = [
    "Aapka Axis Bank debit card block ho gaya hai. Abhi unblock karne ke liye details verify karein: http://axis-card-unblock.top",
    "YONO SBI: Aapka account hold par hai. 12 ghante mein Aadhaar update karo warna account band ho jayega http://yono-sbi-update.cyou",
    "Last warning: aaj raat 10 baje aapka bijli connection kaat diya jayega. Bill update ke liye turant 9765432109 par call karein.",
    "Badhai ho! Aap Jio 5G lucky draw mein select hue ho. Inaam Rs 15,00,000. Apna naam aur account number WhatsApp karo 8123456790 par.",
    "DoT order ke hisaab se aapka mobile number 2 ghante mein band ho jayega. Officer se baat karne ke liye 9 dabayein.",
    "Aapka GST refund Rs 32,100 approve ho gaya hai. Paisa paane ke liye bank account verify karein: http://gst-refund-portal.site",
    "Galti se aapko Google Pay par Rs 10,000 bhej diye. Please 9988112233@okicici par wapas bhej do, bachche ki hospital fees hai.",
    "Har hotel review ke Rs 500 kamao. Roz payment. Telegram join karo: t.me/reviewjobs_daily",
    "Aapke naam ka parcel customs ne pakda hai, usme drugs mile hain. Turant 8826543120 par call karo warna FIR hogi.",
    "Aapka PAN card deactivate ho jayega. Aaj hi link karo: http://pan-link-update.xyz",
    "Congratulations bhai, aapka KBC mein Rs 25 lakh ka inaam nikla hai. Claim ke liye 7019283746 par WhatsApp karo.",
    "Electricity bill pending hai, aaj raat connection cut. Abhi pay karo is link par http://bijli-bill-pay.online",
]
HINDI = [
    "आपका एक्सिस बैंक डेबिट कार्ड ब्लॉक हो गया है। अनब्लॉक करने के लिए अभी जानकारी वेरिफाई करें: http://axis-card-unblock.top",
    "YONO SBI: आपका खाता होल्ड पर है। 12 घंटे में आधार अपडेट करें वरना खाता बंद हो जाएगा http://yono-sbi-update.cyou",
    "अंतिम चेतावनी: आज रात 10 बजे आपका बिजली कनेक्शन काट दिया जाएगा। बिल अपडेट के लिए तुरंत 9765432109 पर कॉल करें।",
    "बधाई हो! आप जियो 5G लकी ड्रॉ में चुने गए हैं। इनाम 15,00,000 रुपये। अपना नाम और खाता नंबर 8123456790 पर व्हाट्सऐप करें।",
    "दूरसंचार विभाग के आदेश से आपका मोबाइल नंबर 2 घंटे में बंद हो जाएगा। अधिकारी से बात करने के लिए 9 दबाएँ।",
    "आपका GST रिफ़ंड 32,100 रुपये मंज़ूर हो गया है। पैसे पाने के लिए बैंक खाता वेरिफाई करें: http://gst-refund-portal.site",
    "गलती से आपको गूगल पे पर 10,000 रुपये भेज दिए। कृपया 9988112233@okicici पर वापस भेज दें, बच्चे की अस्पताल फ़ीस है।",
    "हर होटल रिव्यू के 500 रुपये कमाएँ। रोज़ भुगतान। टेलीग्राम पर जुड़ें: t.me/reviewjobs_daily",
    "आपके नाम का पार्सल कस्टम ने पकड़ा है, उसमें ड्रग्स मिले हैं। तुरंत 8826543120 पर कॉल करें वरना FIR होगी।",
    "आपका PAN कार्ड बंद हो जाएगा। आज ही लिंक करें: http://pan-link-update.xyz",
    "बधाई हो, आपका KBC में 25 लाख का इनाम निकला है। दावा करने के लिए 7019283746 पर व्हाट्सऐप करें।",
    "बिजली बिल बकाया है, आज रात कनेक्शन कटेगा। अभी इस लिंक पर भुगतान करें http://bijli-bill-pay.online",
]


def typos(t, rng):
    def sw(w):
        if len(w) > 3 and w.isalpha() and rng.random() < 0.2:
            i = rng.randrange(1, len(w) - 2)
            return w[:i] + w[i + 1] + w[i] + w[i + 2:]
        return w
    return " ".join(sw(w) for w in t.split(" "))


def homoglyphs(t, rng):
    table = str.maketrans({"o": "0", "i": "1", "a": "@", "e": "3"})
    return " ".join(w.translate(table) if not URL_RE.fullmatch(w) and rng.random() < 0.35 else w for w in t.split(" "))


def split_keywords(t, rng):
    def sp(m):
        w = m.group(0)
        return (" " if rng.random() < 0.5 else ".").join(w)
    return re.sub(r"\b(" + "|".join(KEYWORDS) + r")\b", sp, t, flags=re.I)


def zero_width(t, rng):
    return " ".join(w[:len(w) // 2] + "\u200b" + w[len(w) // 2:] if len(w) > 3 and not URL_RE.fullmatch(w) else w
                    for w in t.split(" "))


def url_obfuscated(t, rng):
    style = rng.choice(["defang", "spaces", "hxxp"])
    def ob(m):
        scheme, host, tld, path = m.group(1) or "", m.group(2), m.group(3), m.group(4) or ""
        if style == "defang":
            return f"{host}[.]{tld}{path}"
        if style == "spaces":
            return f"{host} . {tld}{path}"
        return f"hxxp://{host}.{tld}{path}"
    return URL_RE.sub(ob, t)


PERTURB = {"original": lambda t, r: t, "typos": typos, "homoglyphs": homoglyphs, "split_keywords": split_keywords,
           "zero_width": zero_width, "url_obfuscated": url_obfuscated, "all_caps": lambda t, r: t.upper()}
HAM_PERTURB = ["original", "typos", "zero_width", "all_caps"]


def main():
    det = SMSDetector("models/sms_pipeline.joblib")
    d = pd.read_csv("data/curated/india_sms_test.csv")
    scams, hams = d[d.label == "spam"].message.tolist(), d[d.label == "ham"].message.tolist()
    rng = random.Random(0)

    def run(texts):
        v = [det.predict(t)["verdict"] for t in texts]
        return {"n": len(v), "flagged": round(sum(x != "SAFE" for x in v) / len(v), 3),
                "scam_verdict": round(sum(x == "SCAM" for x in v) / len(v), 3)}

    res = {"scam_detection": {}, "genuine_false_alarms": {}, "examples": {}}
    for name, fn in PERTURB.items():
        texts = [fn(t, rng) for t in scams]
        res["scam_detection"][name] = run(texts)
        res["examples"][name] = texts[1]
    res["scam_detection"]["hinglish_rewrite"] = run(HINGLISH)
    res["scam_detection"]["hindi_rewrite"] = run(HINDI)
    res["scam_detection"]["english_originals_of_rewrites"] = run(scams[:8])
    for name in HAM_PERTURB:
        res["genuine_false_alarms"][name] = run([PERTURB[name](t, rng) for t in hams])
    missed = {k: [t for t in v if det.predict(t)["verdict"] == "SAFE"] for k, v in
              {"hinglish": HINGLISH, "hindi": HINDI}.items()}
    res["missed_rewrites"] = missed
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.json")
    json.dump(res, open(out, "w"), ensure_ascii=False, indent=1)
    print(f"{'perturbation':<32}{'flagged':>9}{'SCAM':>7}")
    for k, v in res["scam_detection"].items():
        print(f"{k:<32}{v['flagged']:>9.0%}{v['scam_verdict']:>7.0%}")
    print("\ngenuine messages: false-alarm rate")
    for k, v in res["genuine_false_alarms"].items():
        print(f"{k:<32}{v['flagged']:>9.0%}")
    print("\nmissed:", json.dumps(missed, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
