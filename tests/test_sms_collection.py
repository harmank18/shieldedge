"""SMS collection tooling: anonymiser, prepare (validate + contributor split), evaluation."""

import importlib.util
import os

import pandas as pd
import pytest

from shieldedge.anonymise import anonymise, find_pii, rehydrate
from shieldedge.sms_detector import SMSDetector

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(rel):
    spec = importlib.util.spec_from_file_location(rel.replace("/", "_"), os.path.join(BASE, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("raw, expected", [
    ("Dear Rahul Sharma, Rs 3,000.00 credited to your A/c XX8890 by UPI from PRIYA K. -SBI",
     "Dear <NAME>, Rs 3,000.00 credited to your A/c XX0000 by UPI from <NAME> -SBI"),
    ("482913 is your OTP for login. Call 1800-425-3800 -HDFC Bank",
     "<CODE> is your OTP for login. Call 1800-425-3800 -HDFC Bank"),
    ("Your OTP for txn of Rs 499 is 7731. Valid 5 min", "Your OTP for txn of Rs 499 is <CODE>. Valid 5 min"),
    ("Update KYC: http://sbi-kyc-help.xyz/u?id=9823012938&n=rahul", "Update KYC: http://sbi-kyc-help.xyz/<PATH>"),
    ("Return to 9182736450@ybl or call +91 98230 12938. UPI Ref 431298765410",
     "Return to <UPI>@ybl or call <PHONE>. UPI Ref <NUM>"),
    ("PAN ABCDE1234F linked to Aadhaar 1234 5678 9012. Mail kyc@sbi-help.in",
     "PAN <PAN> linked to Aadhaar <AADHAAR>. Mail <EMAIL>"),
    ("Dear Customer, call officer 09823012938 now", "Dear Customer, call officer <PHONE> now"),
])
def test_anonymise(raw, expected):
    out = anonymise(raw)
    assert out == expected
    assert find_pii(out) == []
    assert anonymise(out) == out  # idempotent


def test_name_list_and_pii_check():
    assert anonymise("Hello Amit, call Neha bhabhi", names=["Neha", "amit"]) == "Hello <NAME>, call <NAME> bhabhi"
    assert set(find_pii("call 9823012938 or pay x@ybl")) >= {"mobile number", "UPI ID"}


def test_rehydrate_keeps_scam_signals():
    det = SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib"))
    msg = anonymise("Electricity will be disconnected tonight. Call electricity officer 9823012938 immediately")
    res = det.predict(rehydrate(msg))
    assert res["verdict"] != "SAFE"
    assert any("private mobile number" in s for s in res["signals"])


def test_prepare_and_evaluate(tmp_path):
    prep = _load("data/collection/prepare.py")
    raw = tmp_path / "raw"
    raw.mkdir()
    rows = []
    for c in ("C01", "C02", "C03", "C04"):
        rows += [
            {"message": f"Dear Customer, your SBI account will be blocked today. Update PAN at http://sbi-pan-{c.lower()}.top/x",
             "label": "scam", "category": "kyc", "language": "en", "contributor": c, "received": "2026-12", "notes": ""},
            {"message": f"Rs 1,250.00 debited from A/c XX4521 to VPA swiggy@icici. Not you? Call 18002586161 -HDFC Bank {c}",
             "label": "ham", "category": "bank_alert", "language": "en", "contributor": c, "received": "2026-12", "notes": ""},
        ]
    rows.append({"message": "hello", "label": "spam", "category": "x", "language": "en", "contributor": "C05",
                 "received": "", "notes": ""})
    pd.DataFrame(rows).to_csv(raw / "batch1.csv", index=False)
    out = tmp_path / "out"
    stats = prep.prepare(str(raw), str(out), test_share=0.5, seed=1)
    assert stats["needs_review"] == 1 and stats["kept"] == 8
    train, test = pd.read_csv(out / "train.csv"), pd.read_csv(out / "test.csv")
    assert len(train) and len(test)
    assert not set(train.contributor) & set(test.contributor)
    assert "swiggy" not in " ".join(train.message) + " ".join(test.message)  # UPI user part removed

    ev = _load("models/eval_collected_sms.py")
    res = ev.evaluate(str(out / "test.csv"), SMSDetector(os.path.join(BASE, "models", "sms_pipeline.joblib")))
    assert res["overall"]["n"] == len(test)
    assert res["overall"]["recall_scam"] == 1.0 and res["overall"]["false_alarm_rate"] == 0.0


def test_organisation_names_are_kept():
    assert anonymise("Rs 500 paid to AIRTEL PAYMENTS BANK") == "Rs 500 paid to AIRTEL PAYMENTS BANK"
    assert anonymise("Refund from INCOME TAX DEPT pending") == "Refund from INCOME TAX DEPT pending"
    assert anonymise("Rs 3,000 credited by UPI from RAHUL S.") == "Rs 3,000 credited by UPI from <NAME>"


@pytest.mark.parametrize("number", ["982 301 2938", "9823-012-938", "98 23 01 29 38", "+91 982 301 2938", "९८२३०१२९३८"])
def test_phone_numbers_in_any_grouping_are_removed(number):
    assert find_pii(f"call {number} now")
    assert anonymise(f"call {number} now") == "call <PHONE> now"


def test_dates_and_amounts_stay():
    for text in ("Rs 12,450 on 12-05-2026", "balance 99 500 on 12 05 2026", "call 1800-123-4567 or 1930"):
        assert anonymise(text) == text and not find_pii(text)
