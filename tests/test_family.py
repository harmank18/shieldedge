"""Family phone check page: PIN, checking in three languages, share target, privacy."""

import json
import os
import sqlite3

import pytest

from shieldedge.decision_engine import DecisionEngine
from shieldedge.family import create_family_app
from shieldedge.llama_runner import LlamaAdvisoryRunner
from shieldedge.sms_detector import SMSDetector
from shieldedge.storage import AlertLogger
from shieldedge.url_detector import URLDetector

PHONE = {"REMOTE_ADDR": "192.168.1.23"}  # a phone on the home Wi-Fi
SCAM = "आपका SBI खाता आज ब्लॉक हो जाएगा। तुरंत पैन अपडेट करें: http://sbi-pan-seva.top"


@pytest.fixture()
def app_db(tmp_path):
    db = str(tmp_path / "alerts.db")
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(db), pin="4821")
    return app, db


def test_phone_needs_pin(app_db):
    app, _ = app_db
    c = app.test_client()
    assert c.get("/api/session", environ_base=PHONE).get_json()["authed"] is False
    assert c.post("/api/check", json={"text": SCAM}, environ_base=PHONE).status_code == 401
    assert c.post("/api/login", json={"pin": "0000"}, environ_base=PHONE).status_code == 403
    assert c.post("/api/login", json={"pin": "4821"}, environ_base=PHONE).status_code == 200
    assert c.get("/api/session", environ_base=PHONE).get_json()["authed"] is True


def test_pin_attempts_are_limited(app_db):
    app, _ = app_db
    c = app.test_client()
    codes = [c.post("/api/login", json={"pin": str(i)}, environ_base=PHONE).status_code for i in range(6)]
    assert codes[:5] == [403] * 5 and codes[5] == 429
    assert c.post("/api/login", json={"pin": "4821"}, environ_base=PHONE).status_code == 429  # even the right PIN waits


def test_check_in_three_languages_and_privacy(app_db):
    app, db = app_db
    c = app.test_client()  # the device itself (loopback) needs no PIN
    for lang, marker in (("hi", "धोखाधड़ी"), ("hinglish", "scam (dhokhadhadi)"), ("en", "flagged as scam")):
        d = c.post("/api/check", json={"text": SCAM, "lang": lang}).get_json()
        assert d["verdict"] == "SCAM" and d["kind"] == "SMS"
        assert marker in d["explanation"] and len(d["steps"]) == 3
    safe = c.post("/api/check", json={"text": "https://netbanking.hdfcbank.com/netbanking/", "lang": "hi"}).get_json()
    assert safe["verdict"] == "SAFE" and safe["kind"] == "URL" and safe["steps"] == []
    rows = sqlite3.connect(db).execute("SELECT * FROM alerts").fetchall()
    assert rows and SCAM not in json.dumps(rows, ensure_ascii=False)  # only a hash is stored


def test_bad_input(app_db):
    c = app_db[0].test_client()
    assert c.post("/api/check", json={"text": ""}).status_code == 400
    assert c.post("/api/check", json={"text": "x" * 2001}).status_code == 400
    assert c.post("/api/check", json={"text": "hello there", "lang": "xx"}).get_json()["lang"] == "en"


def test_share_target_and_manifest(app_db):
    c = app_db[0].test_client()
    m = json.loads(c.get("/manifest.webmanifest").get_data(as_text=True))
    assert m["share_target"]["action"] == "/share" and m["display"] == "standalone"
    r = c.get("/share", query_string={"title": "SMS", "text": SCAM, "url": "http://sbi-pan-seva.top"})
    assert r.status_code == 302 and r.headers["Location"].startswith("/#share=")
    assert "sbi-pan-seva.top" in __import__("urllib.parse").parse.unquote(r.headers["Location"])


def test_page_and_static(app_db):
    c = app_db[0].test_client()
    page = c.get("/")
    assert page.status_code == 200 and b"/static/family.js" in page.data
    assert "script-src 'self'" in page.headers["Content-Security-Policy"]
    for f in ("family.js", "family.css", "icon.svg"):
        assert c.get(f"/static/{f}").status_code == 200
    assert c.get("/sw.js").status_code == 200
