"""
UPI QR code analysis.

A UPI QR (upi://pay?pa=...&pn=...&am=...&tn=...) is always a *payment request*: scanning it and
entering the UPI PIN sends money from the person scanning to the payee. "Scan this QR to receive
your refund / prize / payment" is therefore always a lie, and one of the most common UPI frauds in
India. You never need a QR code or a UPI PIN to receive money.

The analysis is rule-based and fully offline:
  * always states whom the QR pays (and how much, if preset);
  * SCAM when the note claims you will *receive* money (refund, prize, cashback, KYC, ...);
  * SUSPICIOUS when the amount is preset, or a personal-looking UPI ID uses an organisation's name.
"""

import re
from urllib.parse import parse_qs, urlsplit

RECEIVE_WORDS = re.compile(
    r"refund|prize|reward|cash ?back|winner|won\b|lottery|lucky|receive|recieve|credit|claim|bonus|kyc|verify|"
    r"return|wapas|inaam|jeet|इनाम|रिफ़ंड|रिफंड|कैशबैक|प्राप्त|जीत|वापस", re.I)
ORG_WORDS = re.compile(r"\b(bank|sbi|hdfc|icici|axis|kotak|rbi|npci|govt|government|income tax|gst|police|customs|"
                       r"electricity|bijli|paytm|phonepe|google|amazon|flipkart|lic|uidai|aadhaar|trai|jio|airtel)\b", re.I)
PERSONAL_VPA = re.compile(r"^(\d{10}|[a-z]+[._]?[a-z]*\d*)@(ybl|ibl|axl|okaxis|okhdfcbank|okicici|oksbi|paytm|apl|upi)$", re.I)


def is_upi(payload: str) -> bool:
    return str(payload).strip().lower().startswith("upi://")


def parse_upi(payload: str) -> dict:
    parts = urlsplit(str(payload).strip())
    q = {k.lower(): v[0].strip() for k, v in parse_qs(parts.query, keep_blank_values=False).items()}
    return {"action": parts.netloc.lower() or parts.path.strip("/").lower(), "pa": q.get("pa", ""),
            "pn": q.get("pn", ""), "am": q.get("am", ""), "tn": q.get("tn", ""), "cu": q.get("cu", "INR")}


def analyse_upi(payload: str) -> dict:
    """Detection result (same shape as the other detectors) for a UPI QR payload."""
    u = parse_upi(payload)
    payee = (f"{u['pn'][:40]} ({u['pa'][:60]})" if u["pn"] else u["pa"][:60]) or "an unknown payee"
    amount = u["am"] if re.fullmatch(r"\d{1,9}(\.\d{1,2})?", u["am"] or "") else ""
    signals = [f"This QR code makes a payment of Rs {amount} to {payee}" if amount
               else f"This QR code makes a payment to {payee}"]
    verdict, conf = "SAFE", 0.6

    note = u["tn"][:40]
    if note and RECEIVE_WORDS.search(note):
        signals.append(f"Its note says '{note}', as if you would receive money; scanning a QR never gives you money")
        verdict, conf = "SCAM", 0.92
    if amount:
        signals.append("The amount is already filled in, a common trick to rush the payment")
        if verdict == "SAFE":
            verdict, conf = "SUSPICIOUS", 0.7
    if u["pn"] and ORG_WORDS.search(u["pn"]) and PERSONAL_VPA.match(u["pa"] or ""):
        signals.append(f"The payee name claims an organisation but the UPI ID {u['pa'][:60]} looks personal")
        if verdict == "SAFE":
            verdict, conf = "SUSPICIOUS", 0.75
    if u["action"] not in ("pay", ""):
        signals.append(f"Unusual UPI request type '{u['action'][:20]}'")
        if verdict == "SAFE":
            verdict, conf = "SUSPICIOUS", 0.65

    summary = f"UPI payment to {u['pa'][:60] or 'unknown'}" + (f", Rs {amount}" if amount else "")
    return {"input_type": "UPI_QR", "input": summary, "flow_summary": summary, "verdict": verdict,
            "confidence": conf, "signals": signals, "upi": u}
