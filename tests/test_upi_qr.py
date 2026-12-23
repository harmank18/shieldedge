"""UPI QR codes: scanning one always pays; 'scan to receive' is a scam."""

import io
import os

import pytest
import qrcode

from shieldedge import i18n
from shieldedge.decision_engine import DecisionEngine
from shieldedge.family import create_family_app
from shieldedge.llama_runner import LlamaAdvisoryRunner
from shieldedge.qr_scanner import QRScanner
from shieldedge.sms_detector import SMSDetector
from shieldedge.storage import AlertLogger
from shieldedge.upi_qr import analyse_upi, parse_upi
from shieldedge.url_detector import URLDetector

REFUND = "upi://pay?pa=9876543210@ybl&pn=SBI%20Refund%20Desk&am=4999&tn=Receive%20your%20refund&cu=INR"
SHOP = "upi://pay?pa=sharmagrocery@okaxis&pn=Sharma%20Grocery&cu=INR"
FAKE_BANK = "upi://pay?pa=raju123@ybl&pn=HDFC%20Bank&cu=INR"
PRESET = "upi://pay?pa=sharmagrocery@okaxis&pn=Sharma%20Grocery&am=250&cu=INR"


def _png(data: str, path):
    qrcode.make(data).save(str(path))
    return path


def test_parse_and_verdicts():
    assert parse_upi(REFUND)["pa"] == "9876543210@ybl" and parse_upi(REFUND)["am"] == "4999"
    assert analyse_upi(REFUND)["verdict"] == "SCAM"
    assert analyse_upi(SHOP)["verdict"] == "SAFE"
    assert analyse_upi(FAKE_BANK)["verdict"] == "SUSPICIOUS"
    assert analyse_upi(PRESET)["verdict"] == "SUSPICIOUS"
    assert analyse_upi(SHOP)["signals"][0] == "This QR code makes a payment to Sharma Grocery (sharmagrocery@okaxis)"


@pytest.mark.parametrize("payload", [REFUND, SHOP, FAKE_BANK, PRESET, "upi://collect?pa=x@ybl&pn=Y"])
def test_upi_signals_translated(payload):
    ev = DecisionEngine().evaluate(analyse_upi(payload))
    for lang in ("hi", "hinglish"):
        assert all(i18n.translate_signal(s, lang) != s for s in ev["signals"])
        adv = LlamaAdvisoryRunner.localized_advisory(ev, lang)
        assert len(adv["remediation"]) >= 3


def test_cli_qr_scanner_reads_upi(tmp_path):
    scan = QRScanner(URLDetector("models/url_model.joblib")).scan(str(_png(REFUND, tmp_path / "r.png")))
    assert scan["overall_verdict"] == "SCAM" and scan["results"][0]["upi_analysis"]["verdict"] == "SCAM"


@pytest.fixture()
def client(tmp_path):
    app = create_family_app(URLDetector("models/url_model.joblib"), SMSDetector("models/sms_pipeline.joblib"),
                            DecisionEngine(), LlamaAdvisoryRunner(), AlertLogger(str(tmp_path / "a.db")), pin="4821")
    return app.test_client()


def _upload(client, path, lang="hi", **kw):
    with open(path, "rb") as fh:
        return client.post("/api/check-qr", data={"lang": lang, "image": (io.BytesIO(fh.read()), "qr.png")},
                           content_type="multipart/form-data", **kw)


def test_family_qr_photo(client, tmp_path):
    d = _upload(client, _png(REFUND, tmp_path / "r.png")).get_json()
    assert d["verdict"] == "SCAM" and d["kind"] == "UPI_QR" and "QR स्कैन करने से कभी पैसे नहीं मिलते" in d["explanation"]
    assert "पैसे पाने के लिए कभी भी QR" in d["steps"][0]
    shop = _upload(client, _png(SHOP, tmp_path / "s.png"), lang="en").get_json()
    assert shop["verdict"] == "SAFE" and "Sharma Grocery" in shop["info"][0]
    url = _upload(client, _png("http://paytm-kyc-pending.shop/verify", tmp_path / "u.png"), lang="en").get_json()
    assert url["kind"] == "URL" and url["verdict"] != "SAFE"


def test_family_qr_errors(client, tmp_path):
    blank = tmp_path / "blank.png"
    from PIL import Image
    Image.new("RGB", (200, 200), "white").save(blank)
    assert _upload(client, blank).status_code == 422
    assert client.post("/api/check-qr", data={}, content_type="multipart/form-data").status_code == 400
    assert _upload(client, _png(SHOP, tmp_path / "s.png"), environ_base={"REMOTE_ADDR": "192.168.1.9"}).status_code == 401


def test_pasted_upi_link(client):
    d = client.post("/api/check", json={"text": REFUND, "lang": "hinglish"}).get_json()
    assert d["kind"] == "UPI_QR" and d["verdict"] == "SCAM"
