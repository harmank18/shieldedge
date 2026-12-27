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


def _home_app(tmp_path):
    from shieldedge.family import HomeAlerts, start_home_guard
    from test_live import _capture
    cap = tmp_path / "home.pcap"
    _capture(cap)
    db = str(tmp_path / "alerts.db")
    home = HomeAlerts()
    start_home_guard(str(cap), home, AlertLogger(db), baseline=False).join(timeout=120)
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(db), pin="4821", home=home)
    return app, home


def test_home_alerts_show_the_scan_in_hindi(tmp_path):
    app, home = _home_app(tmp_path)
    assert home.status["flows"] == 66
    c = app.test_client()
    assert c.get("/api/home", environ_base=PHONE).status_code == 401
    d = c.get("/api/home?lang=hi").get_json()
    assert d["enabled"] is True
    kinds = [a["kind"] for a in d["alerts"]]
    assert "port_scan" in kinds
    scan = next(a for a in d["alerts"] if a["kind"] == "port_scan")
    assert "पोर्ट स्कैन" in scan["explanation"] and len(scan["steps"]) == 3
    # one card for the whole scan, not one per probe
    assert kinds == ["port_scan"]


def test_home_alert_filter():
    from shieldedge.family import HomeAlerts
    home = HomeAlerts()
    home.on_flow({"verdict": "ANOMALY", "signals": ["Traffic pattern is more unusual than 99.5% of normal flows"]})
    home.on_flow({"verdict": "SUSPICIOUS", "signals": ["Connects to port 4444, often used by Metasploit/remote shell tools"]})
    assert home.recent() == []
    shell = {"verdict": "ANOMALY", "endpoints": "10.0.0.7:51000 -> 1.2.3.4:4444",
             "signals": ["Connects to port 4444, often used by Metasploit/remote shell tools",
                         "Traffic pattern is more unusual than 99.9% of normal flows"]}
    home.on_flow(shell)
    home.on_flow(dict(shell, endpoints="10.0.0.7:51001 -> 1.2.3.4:4444"))  # same device and port again: no new card
    home.on_flow({"verdict": "ANOMALY", "endpoints": "10.0.0.9:1 -> 10.0.0.1:2",
                  "signals": ["Very short connection that was reset immediately, typical of port scanning"]})
    assert [a["kind"] for a in home.recent()] == ["flow"]


def test_home_disabled_without_live(app_db):
    d = app_db[0].test_client().get("/api/home").get_json()
    assert d == {"enabled": False, "alerts": []}


def test_report_details_only_about_the_scammer(app_db):
    c = app_db[0].test_client()
    msg = "Rs 4,999 credited by mistake. Return it to 9182736450@ybl or call 9823012938 immediately. -Team"
    d = c.post("/api/check", json={"text": msg, "lang": "hi"}).get_json()
    assert d["verdict"] == "SCAM"
    r = d["report"]
    assert "9823012938" in r and "9182736450@ybl" in r and "Received / checked:" in r
    assert "fraudulent SMS" in r
    upi = c.post("/api/check", json={"text": "upi://pay?pa=9876543210@ybl&pn=SBI%20Refund&am=4999&tn=Receive%20refund",
                                     "lang": "en"}).get_json()
    assert "Payee UPI ID: 9876543210@ybl" in upi["report"] and "Amount in QR: Rs 4999" in upi["report"]
    safe = c.post("/api/check", json={"text": "https://netbanking.hdfcbank.com/netbanking/"}).get_json()
    assert "report" not in safe
    toll = c.post("/api/check", json={"text": "Your SBI account is blocked today, update KYC at http://sbi-kyc.top or call 1800-425-3800"}).get_json()
    assert "1800" not in toll.get("report", "").split("Message text:")[0]  # bank toll-free numbers are not 'scammer numbers'


def test_page_has_read_aloud_and_large_text(app_db):
    page = app_db[0].test_client().get("/").get_data(as_text=True)
    assert 'id="speak"' in page and 'id="bigText"' in page and 'id="copyReport"' in page


def test_home_service_dry_run():
    import subprocess
    out = subprocess.run(["bash", "scripts/install_home_service.sh"], capture_output=True, text=True, timeout=30,
                         env={**os.environ, "DRY_RUN": "1", "IFACE": "wlan0", "EXTRA_ARGS": "--beacons"})
    assert out.returncode == 0, out.stderr
    unit = out.stdout
    assert "--family --live wlan0 --port 8090 --beacons" in unit
    assert "EnvironmentFile=/etc/shieldedge/family.env" in unit and "AmbientCapabilities=CAP_NET_RAW" in unit
    assert "SHIELDEDGE_PIN=" not in unit.split("[Unit]")[1]  # the PIN never goes into the unit file


def test_access_point_dry_run():
    import subprocess
    out = subprocess.run(["bash", "scripts/setup_access_point.sh"], capture_output=True, text=True, timeout=30,
                         env={**os.environ, "DRY_RUN": "1", "PASSWORD": "family-test-1"})
    assert out.returncode == 0, out.stderr
    assert "802-11-wireless.mode ap" in out.stdout and "ipv4.method shared" in out.stdout
    assert "ShieldEdge-Home" in out.stdout and "Password:" not in out.stdout
    assert "dnsmasq-shared.d" not in out.stdout.replace("rm -f /etc/NetworkManager/dnsmasq-shared.d", "")
    shield = subprocess.run(["bash", "scripts/setup_access_point.sh"], capture_output=True, text=True, timeout=30,
                            env={**os.environ, "DRY_RUN": "1", "PASSWORD": "family-test-1", "SHIELD": "1"})
    assert "port=0" in shield.stdout and "dns-server" in shield.stdout and "EXTRA_ARGS=--shield" in shield.stdout
    short = subprocess.run(["bash", "scripts/setup_access_point.sh"], capture_output=True, text=True, timeout=30,
                           env={**os.environ, "DRY_RUN": "1", "PASSWORD": "short"})
    assert short.returncode != 0


def test_login_survives_restart_but_not_pin_change(tmp_path):
    secret = str(tmp_path / "local" / "family_secret")
    make = lambda pin: create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                                         DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")),
                                         pin=pin, secret_path=secret)
    c1 = make("4821").test_client()
    assert c1.post("/api/login", json={"pin": "4821"}, environ_base=PHONE).status_code == 200
    cookie = c1.get_cookie("se_family").value
    assert oct(os.stat(secret).st_mode & 0o777) == "0o600"
    c2 = make("4821").test_client()                     # service restarted, same PIN
    c2.set_cookie("se_family", cookie)
    assert c2.get("/api/session", environ_base=PHONE).get_json()["authed"] is True
    c3 = make("9999").test_client()                     # PIN changed: everyone logs in again
    c3.set_cookie("se_family", cookie)
    assert c3.get("/api/session", environ_base=PHONE).get_json()["authed"] is False


def test_security_hardening(app_db, tmp_path):
    app, _ = app_db
    c = app.test_client()
    # non-ASCII PIN input (e.g. Devanagari digits from a Hindi keyboard) must not crash the server
    assert c.post("/api/login", json={"pin": "४८२१"}, environ_base=PHONE).status_code == 403
    # household-wide cap: many addresses cannot multiply the guessing rate
    codes = [c.post("/api/login", json={"pin": "0000"}, environ_base={"REMOTE_ADDR": f"192.168.1.{100 + i}"}).status_code
             for i in range(25)]
    assert codes.count(403) <= 20 and codes[-1] == 429
    page = c.get("/")
    assert page.headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in page.headers["Content-Security-Policy"]
    # decompression bomb: tiny file, huge declared size
    from PIL import Image
    import io
    big = tmp_path / "bomb.png"
    Image.new("1", (9000, 9000)).save(big, optimize=True)
    assert big.stat().st_size < 2_000_000
    r = c.post("/api/check-qr", data={"image": (io.BytesIO(big.read_bytes()), "b.png")}, content_type="multipart/form-data")
    assert r.status_code == 400 and r.get_json()["error"] == "too_big"


def test_weak_pin_refused(monkeypatch):
    from shieldedge import family
    monkeypatch.setattr(family.Flask, "run", lambda *a, **k: None)
    with pytest.raises(SystemExit):
        family.run(host="127.0.0.1", port=0, pin="12")
    with pytest.raises(SystemExit):
        family.run(host="127.0.0.1", port=0, pin="abcd")


def test_feedback_counts_and_opt_in_anonymised_copy(tmp_path):
    import csv
    fb, coll = tmp_path / "fb.json", tmp_path / "collected"
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            feedback_path=str(fb), collect_dir=str(coll))
    c = app.test_client()
    msg = "Dear Rahul, Rs 4,999 credited by mistake. Return it to 9182736450@ybl or call 9823012938 now."
    # no consent: only the count is kept
    r = c.post("/api/feedback", json={"verdict": "SCAM", "right": True, "save": False, "text": msg}).get_json()
    assert r["saved"] is False and r["stats"]["SCAM"] == {"right": 1, "wrong": 0} and not coll.exists()
    # consent: anonymised copy with the family's label, never the raw text
    r = c.post("/api/feedback", json={"verdict": "SCAM", "right": True, "save": True, "text": msg}).get_json()
    assert r["saved"] is True
    rows = list(csv.DictReader(open(coll / "family_page.csv", encoding="utf-8")))
    assert rows[0]["label"] == "scam" and rows[0]["contributor"] == "HOME"
    stored = rows[0]["message"]
    assert "9823012938" not in stored and "Rahul" not in stored and "<PHONE>" in stored and "<UPI>@ybl" in stored
    # 'wrong' flips the label: the family says this SAFE answer was actually a scam
    c.post("/api/feedback", json={"verdict": "SAFE", "right": False, "save": True, "text": "Hello, call me later"})
    rows = list(csv.DictReader(open(coll / "family_page.csv", encoding="utf-8")))
    assert rows[1]["label"] == "scam"
    assert c.post("/api/feedback", json={"verdict": "MAYBE", "right": True}).status_code == 400
    assert c.post("/api/feedback", json={"verdict": "SCAM", "right": True}, environ_base=PHONE).status_code == 401


def test_feedback_rows_pass_the_collection_kit(tmp_path):
    import importlib.util
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            feedback_path=str(tmp_path / "fb.json"), collect_dir=str(tmp_path / "raw"))
    c = app.test_client()
    for text, verdict in [("Your SBI account is blocked today, update KYC at http://sbi-kyc.top/x?id=123456789", "SCAM"),
                          ("Aapka bijli connection aaj raat kat jayega, turant call karo 9812345670", "SCAM"),
                          ("Rs 2,000 debited from A/c XX7788 to VPA zomato@icici. -SBI", "SAFE")]:
        c.post("/api/feedback", json={"verdict": verdict, "right": True, "save": True, "text": text})
    spec = importlib.util.spec_from_file_location("prep", "data/collection/prepare.py")
    prep = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prep)
    stats = prep.prepare(str(tmp_path / "raw"), str(tmp_path / "out"))
    assert stats["kept"] == 3 and stats["needs_review"] == 0


def test_llama_explain_endpoint(app_db, monkeypatch):
    app, _ = app_db
    c = app.test_client()
    from shieldedge.llama_runner import LlamaAdvisoryRunner as R
    monkeypatch.setattr(R, "generate_advisory", lambda self, ev, prompt, **k: {
        "explanation": "This message threatens you and asks for money.", "source": "Llama 3.2 1B-Instruct via ExecuTorch (x.pte)"})
    d = c.post("/api/explain", json={"text": SCAM}).get_json()
    assert d["llm"] is True and "threatens" in d["explanation"]
    assert c.post("/api/explain", json={"text": "https://netbanking.hdfcbank.com/netbanking/"}).status_code == 400
    assert c.post("/api/explain", json={"text": SCAM}, environ_base=PHONE).status_code == 401


def test_trust_counts_in_session(tmp_path):
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="482193",
                            feedback_path=str(tmp_path / "fb.json"), collect_dir=str(tmp_path / "raw"))
    c = app.test_client()
    for right in (True, True, True, False, True, True):
        c.post("/api/feedback", json={"verdict": "SCAM", "right": right})
    assert c.get("/api/session").get_json()["feedback"] == {"right": 5, "total": 6}
    assert "feedback" not in c.get("/api/session", environ_base=PHONE).get_json()  # not before the PIN


def test_home_safety_screen_summary(tmp_path):
    """The home screen: protection status, this week's counts, the timeline and family device names."""
    app, home = _home_app(tmp_path)
    c = app.test_client()
    assert c.get("/api/summary", environ_base=PHONE).status_code == 401
    d = c.get("/api/summary").get_json()
    assert d["week"]["home_alerts"] == 1 and d["protected"]["shield"] is False
    assert d["protected"]["watch"] is bool(home.status.get("running"))  # the test capture has ended
    assert d["timeline"][0]["kind"] == "port_scan"
    # a scam the family checked is counted; a safe one is not; the message text is never stored
    c.post("/api/check", json={"text": SCAM, "lang": "hi"})
    c.post("/api/check", json={"text": "Hi beta, call me when free", "lang": "hi"})
    # a blocked website from the scam shield
    home.on_alert({"kind": "blocked", "src": "192.168.1.23", "target": "sbi-kyc.top", "verdict": "PHISHING"})
    # the companion app reports a warning it showed
    c.post("/api/login", json={"pin": "4821"}, environ_base=PHONE)
    assert c.post("/api/event", json={"detail": "SMS"}, environ_base=PHONE).get_json()["ok"]
    c.post("/api/devices", json={"name": "  Papa's   phone "}, environ_base=PHONE)
    d = c.get("/api/summary", environ_base=PHONE).get_json()
    assert d["week"] == {"blocked": 1, "warned": 2, "home_alerts": 1}
    assert d["you"] == "192.168.1.23" and d["names"]["192.168.1.23"] == "Papa's phone"
    kinds = [e["kind"] for e in d["timeline"]]
    assert kinds[:3] == ["app_warning", "blocked", "checked_scam"]
    blocked = d["timeline"][1]
    assert blocked["detail"] == "sbi-kyc.top" and blocked["name"] == "Papa's phone"
    state = open(os.path.join(os.environ["SHIELDEDGE_FAMILY_STATE"], "family_events.json"), encoding="utf-8").read()
    assert "ब्लॉक" not in state and "Hi beta" not in state


def test_family_events_rolling_and_private(tmp_path):
    from shieldedge.family_events import KEEP, FamilyEvents
    ev = FamilyEvents(str(tmp_path))
    for i in range(KEEP + 20):
        ev.add("blocked", "10.0.0.2", f"x{i}.top", ts=1_000_000 + i)
    assert len(ev.events) == KEEP
    again = FamilyEvents(str(tmp_path))  # survives a restart
    assert len(again.events) == KEEP and again.events[-1]["detail"] == f"x{KEEP + 19}.top"
    assert oct(os.stat(again.path).st_mode & 0o777) == "0o600"
    s = again.summary(now=1_000_000 + KEEP + 20)
    assert s["week"]["blocked"] == KEEP and len(s["timeline"]) == 20
    again.name("10.0.0.2", "")  # empty name removes it
    assert "10.0.0.2" not in again.names


def test_page_has_home_screen_and_emergency_steps(app_db):
    html = app_db[0].test_client().get("/").get_data(as_text=True)
    for marker in ('id="safeBox"', 'id="sosBox"', 'href="tel:1930"', "cybercrime.gov.in", 'id="timeline"'):
        assert marker in html


def test_scan_card_folds_earlier_flow_events():
    from shieldedge.family import HomeAlerts
    from shieldedge.family_events import FamilyEvents
    import tempfile
    home = HomeAlerts()
    home.events = FamilyEvents(tempfile.mkdtemp())
    home.add({"endpoints": "192.168.1.40:5555->192.168.1.1:23", "flow_summary": "telnet"}, "flow")
    home.on_alert({"kind": "port_scan", "src": "192.168.1.40", "target": "192.168.1.1"})
    assert [e["kind"] for e in home.events.events] == ["port_scan"]


def test_app_recognises_the_home_device(app_db):
    """The Android app sends nothing until the device answers HMAC(app key, nonce); the key needs the PIN."""
    import hashlib
    import hmac
    app, _ = app_db
    c = app.test_client()
    assert "app_key" not in c.post("/api/login", json={"pin": "0000"}, environ_base=PHONE).get_json()
    key = c.post("/api/login", json={"pin": "4821"}, environ_base=PHONE).get_json()["app_key"]
    nonce = "0123456789abcdef" * 2
    want = hmac.new(bytes.fromhex(key), nonce.encode(), hashlib.sha256).hexdigest()
    assert app.test_client().get(f"/api/hello?nonce={nonce}", environ_base=PHONE).get_json() == {"proof": want}
    for bad in ("", "xyz", "A" * 32, nonce + "00"):
        assert c.get(f"/api/hello?nonce={bad}", environ_base=PHONE).status_code == 400


def test_app_download(app_db, tmp_path, monkeypatch):
    import shieldedge.family as fam
    app, _ = app_db
    home = "http://192.168.1.50:8090"
    monkeypatch.setattr(fam, "APK_PLACES", ())
    monkeypatch.delenv("SHIELDEDGE_APK", raising=False)
    c = app.test_client()
    c.post("/api/login", json={"pin": "4821"}, environ_base=PHONE, base_url=home)
    assert "app" not in c.get("/api/session", environ_base=PHONE, base_url=home).get_json()          # not built: not offered
    assert c.get("/app/ShieldEdge.apk", environ_base=PHONE, base_url=home).status_code == 404
    apk = tmp_path / "x.apk"
    apk.write_bytes(b"PK" + b"0" * 2_000_000)
    monkeypatch.setenv("SHIELDEDGE_APK", str(apk))
    s = c.get("/api/session", environ_base=PHONE, base_url=home).get_json()
    assert s["app"] == {"mb": 2.0, "address": "http://192.168.1.50:8090"}
    r = c.get("/app/ShieldEdge.apk", environ_base=PHONE, base_url=home)
    assert r.status_code == 200 and r.mimetype == "application/vnd.android.package-archive" and len(r.data) == 2_000_002
    assert c.get("/app/qr.png", environ_base=PHONE, base_url=home).data.startswith(b"\x89PNG")
    stranger = app.test_client()
    assert stranger.get("/app/ShieldEdge.apk", environ_base=PHONE, base_url=home).status_code == 401
    assert "app" not in stranger.get("/api/session", environ_base=PHONE, base_url=home).get_json()


def test_odd_requests_are_refused_not_crashed(app_db):
    app, _ = app_db
    c = app.test_client()
    for body in ("[1]", "null", "5", "{", ""):
        assert c.post("/api/login", data=body, content_type="application/json", environ_base=PHONE).status_code == 403
        assert c.post("/api/check", data=body, content_type="application/json").status_code == 400
    r = c.post("/api/check", data='{"text":"KYC blocked http://sbi-kyc.top \\ud800"}', content_type="application/json")
    assert r.status_code == 200 and r.get_json()["verdict"] == "SCAM"


def test_home_watch_starts_again_after_the_wifi_drops(tmp_path, monkeypatch):
    import io
    import shieldedge.live as live
    from shieldedge.family import HomeAlerts, start_home_guard

    class Stopped:
        stderr = io.BytesIO(b"The interface went down")
        poll = staticmethod(lambda: 1)
    opened, sleeps = [], []
    monkeypatch.setattr(live, "open_source", lambda s: (opened.append(s), (io.BytesIO(b""), Stopped))[1])

    def sleep(s):
        sleeps.append(s)
        if len(sleeps) == 7:
            raise SystemExit
    import shieldedge.family as fam
    monkeypatch.setattr(fam.time, "sleep", sleep)
    start_home_guard("wlan0", HomeAlerts(), AlertLogger(str(tmp_path / "a.db")), baseline=False).join(30)
    assert len(opened) == 7 and sleeps == [20, 40, 80, 160, 300, 300, 300]


def test_no_all_clear_for_a_language_it_cannot_read(app_db):
    app, _ = app_db
    c = app.test_client()
    d = c.post("/api/check", json={"text": "அம்மா, நான் ஆறு மணிக்கு வீட்டுக்கு வருகிறேன்"}).get_json()
    assert (d["verdict"], d["kind"]) == ("UNKNOWN", "LANGUAGE")
    d = c.post("/api/check", json={"text": "உங்கள் SBI கணக்கு முடக்கப்படும்: http://sbi-kyc-update.top"}).get_json()
    assert d["verdict"] == "SCAM" and d["steps"]


def test_page_works_with_a_screen_reader():
    """TalkBack needs a name on every field and button, and cannot reach a field with the hidden attribute."""
    import re
    page = open("shieldedge/family_web/index.html", encoding="utf-8").read()
    for tag in re.findall(r"<(?:input|textarea)[^>]*>", page):
        field = re.search(r'id="(\w+)"', tag)[1]
        assert "aria-label" in tag or f'for="{field}"' in page or field == "fbSave", tag   # fbSave sits inside its label
        assert " hidden" not in tag, tag
    js = open("shieldedge/family_web/family.js", encoding="utf-8").read()
    for key in re.findall(r'data-(?:t|label)="(\w+)"', page):
        assert len(re.findall(rf"\b{key}: ", js)) >= 3, key      # said in all three languages
