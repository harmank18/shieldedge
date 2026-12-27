"""Household scam list: confirmed scams teach ShieldEdge the scammer's numbers, UPI IDs and domains."""

import json

from shieldedge.decision_engine import DecisionEngine
from shieldedge.family import create_family_app
from shieldedge.household import HouseholdList, contact_points
from shieldedge.llama_runner import LlamaAdvisoryRunner
from shieldedge.sms_detector import SMSDetector
from shieldedge.storage import AlertLogger
from shieldedge.url_detector import URLDetector


def test_contact_points_skip_official_and_toll_free():
    pts = contact_points("Call +91 98230 12938 or 1800-425-3800, pay 9182736450@ybl, see http://sbi-kyc.top/x "
                         "or https://www.onlinesbi.sbi/")
    assert ("phone number", "9823012938") in pts and ("UPI ID", "9182736450@ybl") in pts
    assert ("link", "sbi-kyc.top") in pts
    assert not any("1800" in v or "onlinesbi" in v for _, v in pts)


def test_only_hashes_on_disk(tmp_path):
    h = HouseholdList(str(tmp_path / "h.json"))
    assert h.remember("call 9823012938, pay 9182736450@ybl") == 3
    raw = (tmp_path / "h.json").read_text()
    assert "9823012938" not in raw and "ybl" not in raw
    assert HouseholdList(str(tmp_path / "h.json")).matches("call 98230-12938") != []  # survives restart, any format


def test_family_learns_from_confirmed_scam(tmp_path):
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            feedback_path=str(tmp_path / "fb.json"), collect_dir=str(tmp_path / "raw"),
                            household_path=str(tmp_path / "h.json"))
    c = app.test_client()
    first = "Your electricity will be cut tonight. Call officer 9823012938 immediately"
    d = c.post("/api/check", json={"text": first, "lang": "en"}).get_json()
    assert d["verdict"] == "SCAM"
    r = c.post("/api/feedback", json={"verdict": "SCAM", "right": True, "save": False, "text": first}).get_json()
    assert r["learned"] == 1 and not (tmp_path / "raw").exists()   # learned the number, saved no copy
    # weeks later the same scammer sends a harmless-looking message
    later = "Hi, this is Ravi, please call me back on 98230 12938 when free"
    assert SMSDetector("models/sms_pipeline.joblib").predict(later)["verdict"] != "SCAM"  # not certain on its own
    d = c.post("/api/check", json={"text": later, "lang": "hi"}).get_json()
    assert d["verdict"] == "SCAM" and "इस घर ने पहले धोखाधड़ी बताया था" in d["explanation"]
    # a different number is not affected: same verdict as the detector alone
    other = "Hi, please call me back on 9876512345"
    base = SMSDetector("models/sms_pipeline.joblib").predict(other)["verdict"]
    d = c.post("/api/check", json={"text": other, "lang": "en"}).get_json()
    assert d["verdict"] == base and "reported as a scam before" not in d["explanation"]


def test_wrong_safe_answer_also_teaches(tmp_path):
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            feedback_path=str(tmp_path / "fb.json"), collect_dir=str(tmp_path / "raw"),
                            household_path=str(tmp_path / "h.json"))
    c = app.test_client()
    msg = "Hello dear, I sent the parcel details on 9123409876, call me"
    r = c.post("/api/feedback", json={"verdict": "SAFE", "right": False, "text": msg}).get_json()
    assert r["learned"] == 1
    r = c.post("/api/feedback", json={"verdict": "SAFE", "right": True, "text": "call 9000011111"}).get_json()
    assert r["learned"] == 0   # a correct SAFE answer teaches nothing
    assert json.load(open(tmp_path / "h.json"))["hashes"]


def test_bare_number_or_upi_id(tmp_path):
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            feedback_path=str(tmp_path / "fb.json"), collect_dir=str(tmp_path / "raw"),
                            household_path=str(tmp_path / "h.json"))
    c = app.test_client()
    for text in ("9823012938", "+91 98230 12938", "fraud.payee@ybl"):
        assert c.post("/api/check", json={"text": text}).get_json()["verdict"] == "UNKNOWN"
    c.post("/api/feedback", json={"verdict": "SCAM", "right": True,
                                  "text": "Electricity cut tonight, call 9823012938, pay fraud.payee@ybl"})
    for text in ("098230-12938", "fraud.payee@ybl"):
        d = c.post("/api/check", json={"text": text, "lang": "hi"}).get_json()
        assert d["verdict"] == "SCAM" and "इस घर ने पहले धोखाधड़ी बताया था" in d["explanation"]
    assert c.post("/api/check", json={"text": "Call me on 9823012938 tonight"}).get_json()["verdict"] == "SCAM"


def test_shared_sites_are_not_learned_and_mistakes_are_undone(tmp_path):
    from shieldedge.household import HouseholdList, contact_points
    for link in ("https://bit.ly/3xyz", "https://docs.google.com/forms/x", "https://sites.google.com/view/a", "https://forms.gle/a",
                 "https://www.wa.me/x"):
        assert contact_points(f"see {link} now") == [], link
    assert contact_points("see https://sbi-kyc.github.io/a now") == [("link", "sbi-kyc.github.io")]
    h = HouseholdList(str(tmp_path / "h.json"))
    text = "Call 9823012938 or open http://sbi-kyc.top"
    assert h.remember(text) == 2 and h.matches(text)
    assert h.forget(text) == 2 and h.forget(text) == 0 and not HouseholdList(str(tmp_path / "h.json")).matches(text)
