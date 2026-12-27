"""What the Android app warns about away from home: the same detector without the trained link model.

The Kotlin port (Detector.kt) is compared with this Python detector case by case by the Android tests
(models/export_sms_mobile.py writes the expected answers); here we check the policy itself."""

import glob
import importlib.util
import json
import os
import re
import shutil
import subprocess

import pandas as pd
import pytest

from shieldedge import i18n
from shieldedge.sms_detector import UNEXPLAINED_SIGNAL, SMSDetector

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def exporter():
    spec = importlib.util.spec_from_file_location("export_sms_mobile", os.path.join(BASE, "models", "export_sms_mobile.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def phone():
    return SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib"), url_model=False)


def warns(r) -> bool:
    """Red for a scam; amber when only the model is sure, or for a sign in a script it cannot read (Detector.Result.level)."""
    return r["verdict"] == "SCAM" or UNEXPLAINED_SIGNAL in r["signals"] or r["unread"] and r["verdict"] == "SUSPICIOUS"


def test_held_out_messages(phone):
    d = pd.concat([pd.read_csv(f) for f in glob.glob(os.path.join(BASE, "data", "curated", "india_sms_*test.csv"))])
    hit = [warns(phone.predict(t)) for t in d.message]
    scams = sum(h for h, lab in zip(hit, d.label) if lab != "ham")
    false = sum(h for h, lab in zip(hit, d.label) if lab == "ham")
    assert (d.label != "ham").sum() == 108 and scams >= 102   # without the rule layer the first 80 gave 50
    assert (d.label == "ham").sum() == 104 and false == 0


@pytest.mark.parametrize("text", [
    "Shaadi ka card bheja hai! Wedding_Invitation_Card.apk",
    "Install AnyDesk and share the code to get your refund",
    "CBI officer: you are under digital arrest, stay on video call",
    "आपका SBI खाता आज ब्लॉक हो जाएगा। तुरंत पैन अपडेट करें: http://sbi-pan-seva.top"])
def test_clear_cut_scams(phone, text):
    assert phone.predict(text)["verdict"] == "SCAM"


def test_exported_rules_are_complete(exporter):
    rules = json.loads(json.dumps(exporter.rules()))
    for pattern, _ in list(rules["patterns"].values()) + rules["transactional"]:
        # Constructs py() in PyRegex.kt does not translate
        assert not re.search(r"\\[DWBAZ]|\(\?[imsxau]|\[[^\]]*\\S", pattern), pattern
    assert set(rules["steps"]) == set(i18n.LANGS)


def test_parity_cases_reach_every_sms_signal(exporter, tmp_path):
    path = str(tmp_path / "parity.json")
    exporter.export_parity(path)
    seen = {s for c in json.load(open(path)) for s in c["signals"]["en"]}
    rows = [re.compile(p) for p, _, _ in i18n._SIGNALS]
    start = [r.pattern for r in rows].index("Pressure or threat words: (.+)")
    end = next(i for i, r in enumerate(rows) if r.pattern.startswith("This QR code"))
    home_only = ("ShieldEdge blocked", "A device on your network", "Contains a phone number that", "Contains a UPI ID that",
                 "Contains a link that")
    missing = [r.pattern for r in rows[start:end] if not r.pattern.startswith(home_only) and not any(r.fullmatch(s) for s in seen)]
    assert not missing


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_browser_detector_equals_python(exporter, tmp_path):
    """live/detector.js, the detector in the "ShieldEdge Live" page."""
    exporter.export(str(tmp_path))
    exporter.export_parity(str(tmp_path / "parity.json"))
    r = subprocess.run(["node", os.path.join(BASE, "live", "parity.mjs"), str(tmp_path), str(tmp_path / "parity.json")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
