"""Behavioural tests for the detectors, storage and REST API.  Run: pytest -q"""

import os
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from shieldedge.network_detector import FLOW_FEATURE_NAMES, NetworkDetector, cic_to_features  # noqa: E402
from shieldedge.sms_detector import SMSDetector  # noqa: E402
from shieldedge.storage import AlertLogger, hash_input  # noqa: E402
from shieldedge.ui_cli import NET_MODEL_PATH, SMS_MODEL_PATH, URL_MODEL_PATH  # noqa: E402
from shieldedge.url_detector import URLDetector, normalise_url  # noqa: E402

DEMO_FLOWS = os.path.join(BASE_DIR, "data", "samples", "demo_flows.csv")


@pytest.fixture(scope="module")
def url_det():
    return URLDetector(URL_MODEL_PATH)


@pytest.fixture(scope="module")
def sms_det():
    return SMSDetector(SMS_MODEL_PATH)


# ------------------------------------------------------------------ URL
@pytest.mark.parametrize("bad", ["http://[bad", "", "   ", "javascript:alert(1)", "http://", "%%%%", "a" * 5000])
def test_url_never_crashes(url_det, bad):
    r = url_det.predict(bad)
    assert r["verdict"] in {"SAFE", "SUSPICIOUS", "PHISHING"}


def test_scheme_does_not_change_features():
    assert normalise_url("https://www.example.com/a")["norm"] == normalise_url("example.com/a")["norm"]


@pytest.mark.parametrize("url", [
    "https://netbanking.hdfcbank.com/netbanking/", "https://www.onlinesbi.sbi/", "https://www.incometax.gov.in/iec/foportal/",
    "https://www.google.com", "https://en.wikipedia.org/wiki/Phishing",
])
def test_official_and_popular_sites_are_safe(url_det, url):
    assert url_det.predict(url)["verdict"] == "SAFE"


@pytest.mark.parametrize("url", [
    "http://sbi-net-banking-update.xyz/login", "https://hdfc-kyc-update.weebly.com/", "http://paytm-kyc-pending.shop/verify",
])
def test_obvious_phishing_is_flagged(url_det, url):
    assert url_det.predict(url)["verdict"] == "PHISHING"


def test_shortener_is_suspicious_not_phishing(url_det):
    assert url_det.predict("https://bit.ly/3xYz12")["verdict"] == "SUSPICIOUS"


def test_user_content_on_brand_platform_not_called_impersonation(url_det):
    sig = " ".join(url_det.predict("https://docs.google.com/forms/d/e/abc/viewform")["signals"])
    assert "not an official GOOGLE" not in sig


# ------------------------------------------------------------------ SMS
@pytest.mark.parametrize("text", [
    "Your OTP for SBI NetBanking login is 482913. Do not share it with anyone. -SBI",
    "Rs.2,500.00 debited from A/c XX4521 on 17-Nov-26 to VPA zomato@icici. Not you? Call 18001234 -HDFC Bank",
    "Your Amazon order #405-123 has been shipped. Track at https://amzn.in/d/abc",
    "Meeting moved to 3pm tomorrow, room 204",
])
def test_transactional_and_personal_sms_safe(sms_det, text):
    assert sms_det.predict(text)["verdict"] == "SAFE"


@pytest.mark.parametrize("text", [
    "Dear customer your SBI account will be blocked in 24 hours. Update KYC at http://sbi-kyc-verify.top now",
    "Aapka SBI khata band ho jayega. Turant KYC update karo: http://sbi-kyc-help.xyz",
    "Rs 4,999 credited to your account by mistake. Please return it to 9182736450@ybl immediately.",
])
def test_scam_sms_flagged(sms_det, text):
    assert sms_det.predict(text)["verdict"] in {"SCAM", "SUSPICIOUS"}


def test_phone_numbers_masked_in_signals(sms_det):
    r = sms_det.predict("Your electricity will be disconnected tonight. Call officer 9823012938 immediately")
    assert "9823012938" not in " ".join(r["signals"])


# ------------------------------------------------------------------ Network
def test_cic_csv_mapping_and_batch():
    import pandas as pd

    feats = cic_to_features(pd.read_csv(DEMO_FLOWS))
    assert set(FLOW_FEATURE_NAMES) <= set(feats.columns)
    res = NetworkDetector(NET_MODEL_PATH).predict_csv(DEMO_FLOWS)
    assert len(res) == len(feats)
    scans = [r for r in res if r["label"] == "Portscan"]
    assert scans and all(r["verdict"] != "SAFE" for r in scans)


def test_partial_flow_is_reported():
    r = NetworkDetector(NET_MODEL_PATH).predict_flow({"dst_port": 4444, "byte_rate": 2e6, "packet_rate": 600})
    assert r["verdict"] in {"SUSPICIOUS", "ANOMALY"}
    assert any("partial flow data" in s for s in r["signals"])


# ------------------------------------------------------------------ Storage / privacy
def test_storage_hash_only_mark_and_clear(tmp_path):
    db = AlertLogger(str(tmp_path / "a.db"))
    secret = "OTP 123456 for your account"
    aid = db.log_alert("SMS", secret, "SCAM", 0.9)
    import sqlite3

    dump = "".join(str(r) for r in sqlite3.connect(db.db_path).execute("SELECT * FROM alerts"))
    assert secret not in dump and hash_input(secret) in dump
    assert db.mark_false_positive(aid)
    assert db.feedback_stats()["marked_safe_by_user"] == 1
    assert db.clear() == 1 and db.get_recent_alerts() == []


# ------------------------------------------------------------------ REST API
def test_api_health_and_bad_input(tmp_path, monkeypatch):
    pytest.importorskip("flask")
    from shieldedge import api_server

    monkeypatch.setattr(api_server, "_logger", AlertLogger(str(tmp_path / "api.db")))
    c = api_server.app.test_client()
    assert c.get("/health").get_json()["status"] == "ok"
    assert c.post("/analyze/url", json={}).status_code == 400
    r = c.post("/analyze/sms", json={"message": "Your SBI KYC expired, update at http://sbi-kyc.top now"})
    assert r.status_code == 200 and r.get_json()["verdict"] in {"SCAM", "SUSPICIOUS"}


def test_sms_text_cleanup_and_lookalikes():
    from shieldedge.sms_detector import clean_text, unlookalike
    assert clean_text("blo\u200bcked acc\u200bount\ufeff") == "blocked account"
    assert clean_text("आपका खा\u200dता") == "आपका खा\u200dता"  # joiner kept inside Devanagari
    assert unlookalike("Y0ur acc0unt is bl0ck3d, upd@te n0w") == "Your account is blocked, update now"
    keep = "Rs 4,999 to 9182736450@ybl or name@okaxis mail a@b.com A/c XX4521 5G COVID19 http://sbi-l0gin.xyz"
    assert unlookalike(keep) == keep


def test_sms_disguised_scams_still_caught():
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib")
    plain = "Dear Axis Bank user, your debit card is temporarily blocked. Unblock now by verifying details: http://axis-card-unblock.top"
    zw = " ".join(w[:len(w) // 2] + "\u200b" + w[len(w) // 2:] if len(w) > 3 and "://" not in w else w for w in plain.split(" "))
    glyph = plain.replace("blocked", "bl0ck3d").replace("debit", "d3bit").replace("verifying", "v3rify1ng")
    for text in (plain, zw, glyph):
        assert det.predict(text)["verdict"] != "SAFE"
    assert det.predict("Rs.2,500.00 debited from A/c XX4521 to VPA zomato@icici. Not you? Call 18002586161 -HDFC Bank")["verdict"] == "SAFE"


def test_hindi_held_out_set():
    import pandas as pd
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib")
    d = pd.read_csv("data/curated/india_sms_hindi_test.csv")
    v = [det.predict(t)["verdict"] for t in d.message]
    scams = [x for x, lab in zip(v, d.label) if lab == "spam"]
    genuine = [x for x, lab in zip(v, d.label) if lab == "ham"]
    assert sum(x != "SAFE" for x in scams) >= 18          # measured 19/20
    assert all(x == "SAFE" for x in genuine)               # measured 0/15 false alarms


@pytest.mark.parametrize("text", [
    "Dear customer, your SBI reward points 7,250 expire today. Install SBI Rewards app to redeem: http://sbi-rewards.in/SBIRewards.apk",
    "Shaadi ka card bheja hai, zaroor aana! Wedding_Invitation_Card.apk",
    "Aapka parcel atka hua hai. India Post app install karo: indiapost-track.apk",
    "This is HDFC customer care. To process your refund please install AnyDesk and share the 9 digit code with our executive.",
])
def test_app_install_scams(text):
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.decision_engine import DecisionEngine
    r = SMSDetector("models/sms_pipeline.joblib").predict(text)
    assert r["verdict"] == "SCAM" and r["signals"][0].startswith("Asks you to install")
    adv = LlamaAdvisoryRunner().template_advisory(DecisionEngine().evaluate(r), lang="hi")
    assert adv["remediation"][0].startswith("इसे इंस्टॉल न करें")


@pytest.mark.parametrize("text", [
    "Download the official YONO SBI app from Google Play Store or App Store. SBI never asks for your PIN or OTP. -SBI",
    "Update your Airtel Thanks app to get the latest offers. -Airtel",
    "Our IT team will connect with AnyDesk tomorrow at 10 am as discussed in the meeting.",
])
def test_genuine_app_mentions_stay_safe(text):
    from shieldedge.sms_detector import SMSDetector
    assert SMSDetector("models/sms_pipeline.joblib").predict(text)["verdict"] == "SAFE"


def test_apk_link_url():
    from shieldedge.url_detector import URLDetector
    u = URLDetector("models/url_model.joblib")
    assert u.predict("http://sbi-rewards.in/SBIRewards.apk")["verdict"] == "PHISHING"
    assert u.predict("https://play.google.com/store/apps/details?id=com.sbi.lotusintouch")["verdict"] == "SAFE"


def test_2025_scam_types_set():
    import pandas as pd
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib")
    d = pd.read_csv("data/curated/india_sms_2025_types_test.csv")
    v = [det.predict(t)["verdict"] for t in d.message]
    scams = [x for x, lab in zip(v, d.label) if lab == "spam"]
    assert all(x != "SAFE" for x in scams) and scams.count("SCAM") >= 17   # 18/18 flagged; one is model-only (yellow)
    assert all(x == "SAFE" for x, lab in zip(v, d.label) if lab == "ham")        # 0/12 false alarms


def test_short_keywords_need_whole_words():
    from shieldedge.sms_detector import SMSDetector
    a = SMSDetector("models/sms_pipeline.joblib").analyse("Police from the company will visit")
    assert "lic" not in a["authority"] and "pan" not in a["authority"] and "police" in a["authority"]


def test_investment_set():
    import pandas as pd
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib")
    d = pd.read_csv("data/curated/india_sms_investment_test.csv")
    v = [det.predict(t)["verdict"] for t in d.message]
    assert all(x == "SCAM" for x, lab in zip(v, d.label) if lab == "spam")                # 12/12 red
    assert sum(x != "SAFE" for x, lab in zip(v, d.label) if lab == "ham") <= 1            # measured 1/10 (yellow)


def test_whatsapp_formatting_does_not_change_verdicts():
    from shieldedge.sms_detector import SMSDetector, clean_text
    det = SMSDetector("models/sms_pipeline.joblib")
    plain = "आपके आधार से जुड़ा सिम कार्ड 24 घंटे में बंद हो जाएगा। केवाईसी अपडेट के लिए 1 दबाएँ या 8899001122 पर कॉल करें।"
    forwarded = "Forwarded many times\n🚨 आपके *आधार* से जुड़ा सिम कार्ड 24 घंटे में *बंद* हो जाएगा। ⚠️ केवाईसी अपडेट के लिए 1 दबाएँ या 8899001122 पर कॉल *करें*। 🙏🙏"
    assert det.predict(plain)["verdict"] == det.predict(forwarded)["verdict"] == "SCAM"
    assert clean_text("pay ₹500 to @hr_priya_jobs at http://x.top/a_b ✅") == "pay ₹500 to @hr_priya_jobs at http://x.top/a_b"


@pytest.mark.parametrize("text, sender, verdict", [
    ("Dear customer, your SBI account KYC is pending. Please visit your branch.", "+91 98230 12938", "SCAM"),
    ("Dear customer, your SBI account KYC is pending. Please visit your branch.", "VM-SBIINB", "SAFE"),
    ("Rs 2,000 debited from A/c XX7788 to VPA zomato@icici. -SBI", "JD-SBIINB-T", "SAFE"),
    ("Your HDFC card is blocked. Update KYC at http://hdfc-kyc.top", "AD-HDFCBK", "SCAM"),   # header never overrides a risky link
    ("Your HDFC reward points expire today. Redeem now.", "AD-OFFERZ", "SUSPICIOUS"),
    ("Hi beta, call me when free", "9823012938", "SAFE"),
])
def test_sender_check(text, sender, verdict):
    from shieldedge.sms_detector import SMSDetector
    assert SMSDetector("models/sms_pipeline.joblib").predict(text, sender=sender)["verdict"] == verdict


def test_sender_on_family_page(tmp_path):
    from shieldedge.decision_engine import DecisionEngine
    from shieldedge.family import create_family_app
    from shieldedge.llama_runner import LlamaAdvisoryRunner
    from shieldedge.sms_detector import SMSDetector
    from shieldedge.url_detector import URLDetector
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            household_path=str(tmp_path / "h.json"))
    c = app.test_client()
    msg = "Dear customer, your SBI account KYC is pending. Please visit your branch."
    d = c.post("/api/check", json={"text": msg, "sender": "9823012938", "lang": "hi"}).get_json()
    assert d["verdict"] == "SCAM" and "निजी मोबाइल नंबर से भेजा गया है" in d["explanation"]
    assert c.post("/api/check", json={"text": msg, "sender": "VM-SBIINB"}).get_json()["verdict"] == "SAFE"


@pytest.mark.parametrize("url, safe", [
    ("https://www.hdfc.bank.in/", True), ("https://icici.bank.in/login", True), ("https://onlinesbi.sbi.bank.in/", True),
    ("https://www.tatapower.com/payments", True),
    ("https://sbi.bank.in.evil.top/", False), ("https://hdfc-bank.in/login", False), ("https://sbibank.in/kyc", False),
])
def test_rbi_bank_in_domains(url, safe):
    """Banks moved to .bank.in in 2025 (only licensed banks can register it); look-alikes stay flagged."""
    from shieldedge.url_detector import URLDetector
    assert (URLDetector("models/url_model.joblib").predict(url)["verdict"] == "SAFE") is safe


@pytest.mark.parametrize("text, safe", [
    ("Reminder: aapka HDFC credit card bill Rs 8,450 due hai. Pay: https://www.hdfcbank.com/personal/payments", True),
    ("Your Tata Power account 7829456312 will be disconnected if Rs 2,750 is not paid. Visit https://www.tatapower.com/payments", True),
    # an official link does not excuse another way to reach the victim, a secret code, or a hidden host
    ("Urgent: your HDFC card is blocked, see https://www.hdfcbank.com and call 9823012938 immediately", False),
    ("Urgent! PhonePe KYC pending. Verify OTP 845761 now: https://www.phonepe.com/kyc", False),
    ("Urgent: SBI account blocked, KYC at https://www.sbi.co.in and https://sbi-kyc.top", False),
    ("Congratulations, you won the KBC lottery prize! Claim: https://docs.google.com/forms/d/1", False),
])
def test_official_links_only(text, safe):
    from shieldedge.sms_detector import SMSDetector
    assert (SMSDetector("models/sms_pipeline.joblib").predict(text)["verdict"] == "SAFE") is safe


def test_account_numbers_are_not_phone_numbers():
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib")
    assert not det.analyse("Electricity account 6392748190 has a pending amount")["phones"]
    assert det.analyse("Electricity cut tonight, call officer 9823012938")["phones"]


def test_models_are_read_once_and_reread_when_changed(tmp_path):
    import joblib
    from shieldedge.model_store import load_model
    from shieldedge.url_detector import URLDetector
    a, b = URLDetector("models/url_model.joblib"), URLDetector(os.path.abspath("models/url_model.joblib"))
    assert a.bundle is b.bundle
    path = str(tmp_path / "m.joblib")
    joblib.dump({"v": 1}, path)
    assert load_model(path) == {"v": 1}
    joblib.dump({"v": "a new model"}, path)
    assert load_model(path) == {"v": "a new model"}


@pytest.mark.parametrize("text, code", [
    ("123456 is your OTP for SBI transaction of Rs.5,000", True), ("Your WhatsApp code: 123-456", True),
    ("Use verification code 4821 to log in", True), ("आपका ओटीपी 482913 है", True),
    ("Never share your OTP with anyone", False), ("OTP help: call 9823012938", False), ("Rs 2,500.00 debited, not OTP", False),
])
def test_messages_with_a_one_time_code(text, code):
    from shieldedge.sms_detector import OTP_DIGITS, OTP_WORDS
    assert bool(OTP_WORDS.search(text) and OTP_DIGITS.search(text)) is code


@pytest.mark.parametrize("url_model", [True, False])  # the home device and the phone
def test_scripts_the_model_cannot_read(url_model):
    """Tamil, Urdu, Bengali...: the model's score means nothing there, so only links, numbers and names count."""
    import pandas as pd
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib", url_model=url_model)
    d = pd.read_csv("data/curated/india_sms_scripts_test.csv")
    assert d.source.nunique() == 9
    for r in d.itertuples():
        res = det.predict(r.message)
        assert res["unread"] and (res["verdict"] != "SAFE") == (r.label == "spam"), (r.message, res)
        assert res["verdict"] == "SAFE" or res["signals"], r.message      # every warning has a reason
        assert not any("Devanagari" in s for s in res["signals"]), r.message  # Bengali and Odia share its full stop
    for readable in ("आपका SBI खाता ब्लॉक है", "Mummy, ghar aa raha hoon", "Hi, meet at 6? \u0b85\u0bae\u0bcd\u0bae\u0bbe", "123456", ""):
        assert not det.predict(readable)["unread"], readable


def test_marathi_and_shared_phone_numbers():
    import pandas as pd
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib", url_model=False)
    for name in ("marathi_dev", "marathi_test"):
        d = pd.read_csv(f"data/curated/india_sms_{name}.csv")
        wrong = [m for m, lab in zip(d.message, d.label) if (det.predict(m)["verdict"] != "SAFE") != (lab == "spam")]
        assert not wrong, wrong
    for text in ("प्लंबर का नंबर 9822098220 है", "भैया, दुकान का नया नंबर 9823012938 है, शाम को फ़ोन करना"):
        assert det.predict(text)["verdict"] == "SAFE", text


@pytest.mark.parametrize("text", ["hello", "Hi", "Hello, how are you?", "123456", "free now?", "hello papa", "👍", "नमस्ते", "ok"])
def test_a_few_ordinary_words_are_not_suspicious(text):
    from shieldedge.sms_detector import SMSDetector
    det = SMSDetector("models/sms_pipeline.joblib", url_model=False)
    assert det.predict(text)["verdict"] == "SAFE"
    assert det.predict(text + " http://sbi-kyc.top")["verdict"] != "SAFE"  # a few words with a bad link still warn


@pytest.mark.parametrize("text", [
    "Your refund of Rs 4,999 is ready. Scan the QR and enter UPI PIN to receive the money: refund.desk@ybl",
    "Enter your UPI PIN to receive Rs 2,000 cashback",
    "To get your refund, scan this QR code",
    "Paise paane ke liye QR scan karein aur UPI PIN daalein",
    "पैसे पाने के लिए QR कोड स्कैन करें और UPI PIN डालें"])
def test_paying_is_never_receiving(text):
    from shieldedge import i18n
    from shieldedge.sms_detector import SMSDetector
    r = SMSDetector("models/sms_pipeline.joblib", url_model=False).predict(text)
    assert r["verdict"] == "SCAM" and "to receive money" in r["signals"][0], r
    assert "UPI PIN" in i18n.translate_signal(r["signals"][0], "hi") != r["signals"][0]


@pytest.mark.parametrize("text,sender", [
    ("You never need to enter your UPI PIN or scan a QR code to receive money. -NPCI", "VM-NPCIIN"),
    ("UPI PIN is not required to receive money. Beware of fraud.", "VM-HDFCBK"),
    ("पैसे पाने के लिए UPI PIN की ज़रूरत नहीं होती", "VM-SBIINB"),
    ("Scan the QR code at the gate to get your entry pass", None),
    ("Your electricity bill of Rs 1,840 is due on 5 Jan. Pay at https://www.tatapower.com or at any payment counter.", "VK-TATAPW"),
    ("Your Aadhaar is now linked with your UAN", "VM-EPFOHO"),
    ("Papa, bijli ka bill bhar diya", "+91 98230 12938"),
    ("Police station ke paas hoon, 10 minute mein aata hoon", "9823012938")])
def test_ordinary_messages_that_only_look_like_it(text, sender):
    from shieldedge.sms_detector import SMSDetector
    assert SMSDetector("models/sms_pipeline.joblib", url_model=False).predict(text, sender=sender)["verdict"] == "SAFE"


def test_new_number_scam_in_hinglish():
    from shieldedge.sms_detector import SMSDetector
    d = SMSDetector("models/sms_pipeline.joblib", url_model=False)
    assert d.predict("Hi Papa, mera phone toot gaya, yeh mera naya number hai. Please turant Rs 15,000 bhej do rohan.new@ybl par")["verdict"] == "SCAM"
    assert d.predict("Papa doodh ke liye 100 bhej do", sender="Riya")["verdict"] == "SAFE"
