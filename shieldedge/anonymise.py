"""
Anonymise SMS text before it is stored, shared within the team or used for training.

Removes what identifies a person and keeps what identifies a scam:
  * links      -> scheme + host kept (cheap domains and brand look-alikes are the scam signal),
                  path and query replaced by /<PATH> (they can carry personal tokens)
  * e-mails    -> <EMAIL>
  * UPI IDs    -> <UPI>@bankhandle (the handle stays: "@ybl" vs a bank's own handle matters)
  * PAN        -> <PAN>,  Aadhaar -> <AADHAAR>
  * mobiles    -> <PHONE>; toll-free / official short numbers (1800..., 1930, 1909) are kept
  * masked account / card numbers (A/c XX4521) -> XX0000, keeping the bank-alert pattern
  * OTPs / codes -> <CODE>, other long numbers (refs, account numbers) -> <NUM>
  * names after salutations (Dear Rahul), upper-case payer names in bank alerts
    (by UPI from RAHUL S.) and any names in a contributor-supplied list -> <NAME>
Amounts, dates, sender tags and wording are kept.

`find_pii` re-checks anonymised text; data/collection/prepare.py refuses rows where it finds
anything. Names written in Devanagari are not detected automatically: contributors review
every row (see data/collection/README.md).
"""

import re

_URL = re.compile(r"\b((?:https?://)?(?:www\.)?(?:[a-z0-9-]+\.)+[a-z]{2,24})(/[^\s]*)?", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
_UPI = re.compile(r"\b[\w.-]+@([a-z][a-z0-9]{1,15})\b", re.I)
_PAN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_AADHAAR = re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)")  # unspaced 12 digits fall to <NUM>
_PHONE = re.compile(r"(?<![\w])(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
# However people group the digits (982 301 2938, 98 23 01 29 38) and in Devanagari digits
_PHONE_GROUPED = re.compile(r"(?<![\w,.-])(?:\+?(?:91|९१)[\s-]?|[0०])?[6-9६-९](?:[\s-]?\d){9}(?![\d,]|[\s-]\d)")
_TOLLFREE = re.compile(r"(?<![\d-])(1800[\d-]{6,10}|1860[\d-]{6,10}|1930|1909|1947|139|112)(?![\d-])")
_MASKED_ACCT = re.compile(r"\b([Xx*]{2,})\d{2,6}\b")
_CODE = re.compile(r"(?<!<)\b(otp|code|pin|password|passcode)\b([^\d\n]{0,25})\d{4,8}\b", re.I)
_CODE_IS = re.compile(r"(?<!<)\b(otp|code|pin|password)\b([^\n]{0,40}?\b(?:is|:)\s*)\d{4,8}\b", re.I)
_CODE_BEFORE = re.compile(r"\b\d{4,8}(?=\s+is\s+(?:your|the)\s+(?:otp|code|verification|one time))", re.I)
_LONGNUM = re.compile(r"(?<![\d,.])\d{6,}(?![\d,])")
_SALUTATION = re.compile(r"\b(Dear|Hi|Hello|Hey|Mr\.?|Mrs\.?|Ms\.?|Shri|Smt\.?|Sri)\s+((?:[A-Z][a-z]+)(?:\s+[A-Z][a-z]+){0,2})")
_GENERIC = {"customer", "user", "sir", "madam", "member", "valued", "cardholder", "subscriber", "friend", "all",
            "team", "candidate", "student", "parent", "applicant", "winner"}
_CAPS_PAYER = re.compile(r"\b(from|by|to)\s+(?!UPI\b|NEFT\b|IMPS\b|RTGS\b|VPA\b|ATM\b|A/C\b)([A-Z]{2,}(?:\s+[A-Z]{1,}\.?){0,3})(?=[\s.,]|$)")

_PLACEHOLDER = re.compile(r"<[A-Z]+>")
# Upper-case words that name organisations, not people: payer/payee groups containing one stay as they are.
_ORG_WORDS = {"BANK", "CARD", "CARDS", "PAY", "PAYMENTS", "LTD", "LIMITED", "PVT", "INDIA", "DEPT", "DEPARTMENT",
              "INCOME", "TAX", "GST", "POLICE", "COURT", "CUSTOMS", "GOVT", "SERVICES", "INSURANCE", "FINANCE",
              "TELECOM", "ELECTRICITY", "BOARD", "MUNICIPAL", "CORPORATION", "STORE", "MART", "FOODS", "MOTORS",
              "SBI", "HDFC", "ICICI", "AXIS", "KOTAK", "PNB", "BOB", "CANARA", "YES", "IDFC", "INDUSIND", "RBL",
              "AIRTEL", "JIO", "VI", "BSNL", "PAYTM", "PHONEPE", "GPAY", "AMAZON", "FLIPKART", "SWIGGY", "ZOMATO",
              "IRCTC", "LIC", "UIDAI", "NPCI", "RBI", "TRAI", "DOT", "EPFO", "NSDL", "UTI", "KBC", "UPI"}


def anonymise(text: str, names=()) -> str:
    text = str(text)
    kept = {}

    def keep(m):  # protect toll-free numbers from the phone/number rules
        key = f"\x00{len(kept)}\x00"
        kept[key] = m.group(0)
        return key

    text = _TOLLFREE.sub(keep, text)
    text = _EMAIL.sub("<EMAIL>", text)
    text = _UPI.sub(lambda m: f"<UPI>@{m.group(1)}", text)
    text = _URL.sub(lambda m: m.group(1) + ("/<PATH>" if m.group(2) and len(m.group(2)) > 1 else ""), text)
    text = _PAN.sub("<PAN>", text)
    text = _AADHAAR.sub("<AADHAAR>", text)
    text = _PHONE.sub("<PHONE>", text)
    text = _PHONE_GROUPED.sub("<PHONE>", text)
    text = _MASKED_ACCT.sub(lambda m: m.group(1) + "0000", text)
    text = _CODE.sub(lambda m: f"{m.group(1)}{m.group(2)}<CODE>", text)
    text = _CODE_IS.sub(lambda m: f"{m.group(1)}{m.group(2)}<CODE>", text)
    text = _CODE_BEFORE.sub("<CODE>", text)
    text = _LONGNUM.sub("<NUM>", text)

    def salutation(m):
        words = m.group(2).split()
        return m.group(0) if words[0].lower() in _GENERIC else f"{m.group(1)} <NAME>"

    text = _SALUTATION.sub(salutation, text)
    text = _CAPS_PAYER.sub(lambda m: m.group(0) if set(re.findall(r"[A-Z]+", m.group(2))) & _ORG_WORDS
                           else f"{m.group(1)} <NAME>", text)
    for name in sorted({n.strip() for n in names if n and n.strip()}, key=len, reverse=True):
        text = re.sub(rf"(?<!\w){re.escape(name)}(?!\w)", "<NAME>", text, flags=re.I)
    for key, value in kept.items():
        text = text.replace(key, value)
    return text


def find_pii(text: str) -> list:
    """Personal data still present in (supposedly anonymised) text; empty list = clean."""
    probe = _PLACEHOLDER.sub(" ", _TOLLFREE.sub(" ", str(text)))
    found = []
    for label, rx in (("e-mail", _EMAIL), ("PAN", _PAN), ("Aadhaar-like number", _AADHAAR),
                      ("mobile number", _PHONE), ("mobile number", _PHONE_GROUPED), ("long number", _LONGNUM)):
        if rx.search(probe):
            found.append(label)
    if re.search(r"[\w.-]+@[a-z]", probe.replace("<UPI>@", ""), re.I):
        found.append("UPI ID")
    if _URL.search(probe) and any(m.group(2) and len(m.group(2)) > 1 for m in _URL.finditer(probe)):
        found.append("link path")
    return found


_FAKE = {"<PHONE>": "9876500000", "<UPI>": "payee", "<EMAIL>": "someone@example.com", "<PAN>": "AAAAA0000A",
         "<AADHAAR>": "0000 0000 0000", "<CODE>": "123456", "<NUM>": "1234567", "<NAME>": "Name", "/<PATH>": "/page"}


def rehydrate(text: str) -> str:
    """Replace placeholders with harmless fake values of the same shape, so the detectors see a
    phone number where there was one (they look for real patterns, not placeholders)."""
    text = str(text)
    for k, v in _FAKE.items():
        text = text.replace(k, v)
    return text
