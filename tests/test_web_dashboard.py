import pytest

import shieldedge.web_dashboard as wd
from shieldedge.storage import AlertLogger


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db = tmp_path_factory.mktemp("db") / "alerts.db"
    orig = wd.AlertLogger
    wd.AlertLogger = lambda: AlertLogger(str(db))  # never touch the real audit log
    try:
        dash = wd.Dashboard(replay=False)
    finally:
        wd.AlertLogger = orig
    return wd.create_app(dash).test_client()


def test_index_and_static(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200


def test_analyze_url_and_sms(client):
    r = client.post("/api/analyze", json={"text": "http://sbi-net-banking-update.xyz/login"}).get_json()
    assert r["kind"] == "URL" and r["verdict"] == "PHISHING" and r["alert_id"]
    assert r["steps"] and r["source"] == "you"
    r = client.post("/api/analyze", json={"text": "Rs.2,500.00 debited from A/c XX4521 to VPA zomato@icici. "
                                                   "Not you? Call 18002586161 -HDFC Bank"}).get_json()
    assert r["kind"] == "SMS" and r["verdict"] == "SAFE" and r["alert_id"] is None


def test_analyze_rejects_bad_input(client):
    assert client.post("/api/analyze", json={"text": ""}).status_code == 400
    assert client.post("/api/analyze", json={"text": "x" * 2000}).status_code == 400


def test_evidence_never_sent_to_browser(client):
    r = client.post("/api/analyze", json={"text": "http://paytm-kyc-pending.shop/verify"}).get_json()
    assert "evidence" not in r
    assert "evidence" not in client.get(f"/api/event/{r['id']}").get_json()


def test_explain_refuses_safe_items(client):
    r = client.post("/api/analyze", json={"text": "https://netbanking.hdfcbank.com/netbanking/"}).get_json()
    assert r["verdict"] == "SAFE"
    body = client.get(f"/api/explain/{r['id']}").get_data(as_text=True)
    assert "Only flagged items" in body


def test_stats_device_quality_alerts(client):
    s = client.get("/api/stats").get_json()
    assert s["counts"]["URL"] and len(s["timeline"]) == 120
    d = client.get("/api/device").get_json()
    assert d["external_connections"] == 0 and d["cpu"]
    assert "detection" in client.get("/api/quality").get_json()
    a = client.get("/api/alerts").get_json()
    assert a["alerts"] and client.post(f"/api/alerts/{a['alerts'][0]['id']}/safe").get_json()["ok"]
    assert client.post("/api/alerts/clear").get_json()["deleted"] >= 1


def test_explain_in_hindi_and_hinglish(client):
    import json
    r = client.post("/api/analyze", json={"text": "http://sbi-net-banking-update.xyz/login"}).get_json()
    for lang, marker in (("hi", "फ़िशिंग"), ("hinglish", "phishing (nakli link)")):
        body = client.get(f"/api/explain/{r['id']}?lang={lang}").get_data(as_text=True)
        done = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")][-1]
        assert done["type"] == "done" and done["lang"] == lang
        assert marker in done["explanation"] and done["source"].startswith("ShieldEdge vetted")
        assert len(done["remediation"]) == 3 and done["caveat"]
    assert client.get(f"/api/explain/{r['id']}?lang=fr").status_code == 400


def test_language_selector_in_page(client):
    html = client.get("/").get_data(as_text=True)
    assert 'id="langSel"' in html and "हिंदी" in html


def test_live_feed_from_capture(tmp_path):
    from test_live import _capture
    db = tmp_path / "alerts.db"
    orig = wd.AlertLogger
    wd.AlertLogger = lambda: AlertLogger(str(db))
    try:
        dash = wd.Dashboard(replay=False)
    finally:
        wd.AlertLogger = orig
    cap = tmp_path / "cap.pcap"
    _capture(cap)
    dash.live_loop(str(cap), safe_per_s=1000)
    events = list(dash.hub.by_id.values())
    live = [e for e in events if e["source"] == "live"]
    assert len(live) >= 66 and all(e["kind"] == "NETWORK" for e in live)
    scans = [e for e in live if "typical of a port scan" in " ".join(e["signals"])]
    assert len(scans) == 1 and scans[0]["verdict"] == "ANOMALY" and scans[0]["alert_id"]
    client = wd.create_app(dash).test_client()
    assert client.get(f"/api/event/{scans[0]['id']}").get_json()["source"] == "live"


def test_live_feed_caps_safe_flows(tmp_path):
    from test_live import _capture
    dash = wd.Dashboard.__new__(wd.Dashboard)  # only the pieces live_loop needs
    published = []
    dash.net = wd.NetworkDetector(wd.os.path.join(wd.MODELS, "network_model.joblib"))
    dash.url = wd.URLDetector(wd.os.path.join(wd.MODELS, "url_model.joblib"))  # live mode also checks DNS lookups
    dash._publish_live = lambda det, display: published.append(det)
    cap = tmp_path / "cap.pcap"
    _capture(cap)
    dash.live_loop(str(cap), safe_per_s=0)
    assert published and all(d["verdict"] != "SAFE" for d in published)


def test_live_feed_bad_source_keeps_running(tmp_path, capsys):
    dash = wd.Dashboard.__new__(wd.Dashboard)
    dash.net = None
    bad = tmp_path / "not_a_pcap.bin"
    bad.write_bytes(b"hello")
    dash.live_loop(str(bad))
    assert "live capture stopped" in capsys.readouterr().out


def test_home_view_from_live_capture(tmp_path):
    from test_live import _capture
    orig = wd.AlertLogger
    wd.AlertLogger = lambda: AlertLogger(str(tmp_path / "alerts.db"))
    try:
        dash = wd.Dashboard(replay=False)
    finally:
        wd.AlertLogger = orig
    client = wd.create_app(dash).test_client()
    assert client.get("/api/home").get_json()["live"] is False
    cap = tmp_path / "cap.pcap"
    _capture(cap)
    dash.live_loop(str(cap), safe_per_s=1000, baseline=False)
    h = client.get("/api/home").get_json()
    assert h["live"] is True and h["flows"] == 66 and h["n_devices"] >= 2
    scanner = next(d for d in h["devices"] if d["ip"] == "10.0.0.66")
    assert scanner["alerts"] == 1 and h["devices"][0]["ip"] == "10.0.0.66"    # devices with alerts first
    assert h["alerts"][0]["kind"] == "port_scan"
    assert 'id="homeCard"' in client.get("/").get_data(as_text=True)
