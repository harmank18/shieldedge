"""The Android app's offline rules (LocalRules.kt), mirrored in Python by reading the regexes from the Kotlin file.

Keeps the app and the measurement in sync: if a regex in the app changes, this test runs the new one."""

import os
import re

import pandas as pd

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KT = os.path.join(BASE, "android", "ShieldEdgeCompanion", "app", "src", "main", "java", "in", "shieldedge",
                  "companion", "LocalRules.kt")


def _rules():
    src = open(KT, encoding="utf-8").read()
    rx = {name: re.compile(pat, re.I) for name, pat in re.findall(r'private val (\w+) = Regex\("""(.*?)"""', src)}
    return rx, src


def reason(text: str):
    rx, _ = _rules()
    if rx["apk"].search(text):
        return "apk"
    if rx["screenShare"].search(text):
        return "screen-sharing app"
    if rx["arrest"].search(text) and not rx["advisory"].search(text):
        return "arrest"
    if rx["cheapTld"].search(text) and rx["pressure"].search(text):
        return "cheap link + pressure"
    if rx["receiveQr"].search(text):
        return "qr"
    return None


def test_mirror_matches_kotlin_structure():
    rx, src = _rules()
    assert set(rx) == {"apk", "cheapTld", "pressure", "arrest", "screenShare", "receiveQr", "advisory"}
    assert "!advisory.containsMatchIn(text)" in src


def test_offline_rules_are_quiet_on_genuine_messages():
    flagged, total = 0, 0
    for f in ["india_sms_test.csv", "india_sms_hindi_test.csv", "india_sms_2025_types_test.csv",
              "india_sms_investment_test.csv"]:
        d = pd.read_csv(os.path.join(BASE, "data", "curated", f))
        for t, lab in zip(d.message, d.label):
            if lab == "ham":
                total += 1
                flagged += reason(t) is not None
    assert total == 67 and flagged == 0          # 0/67 team-written genuine messages


def test_offline_rules_catch_clear_cut_scams():
    for text in ["Shaadi ka card bheja hai! Wedding_Invitation_Card.apk",
                 "Install AnyDesk and share the code to get your refund",
                 "CBI officer: you are under digital arrest, stay on video call",
                 "Your SBI KYC is blocked, update now at http://sbi-kyc.top",
                 "Scan this QR to receive your refund of Rs 4999"]:
        assert reason(text) is not None, text
    assert reason("Police and CBI never arrest anyone on a video call. Call 1930.") is None
