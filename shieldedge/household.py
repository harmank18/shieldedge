"""
Household scam list: ShieldEdge learns from the family's own confirmations.

When the family confirms a message was a scam, the scammer's contact points (mobile numbers, UPI IDs
and link domains) are remembered on this device. Only salted SHA-256 hashes are stored, so the file
reveals nothing on its own. Later messages that contain one of them are flagged at once. Toll-free
and official short numbers, and official bank/government domains, are never added.
"""

import hashlib
import json
import os
import secrets
import threading

from shieldedge.anonymise import _PHONE as LOOSE_PHONE  # +91 98230 12938, 98230-12938, 09823012938
from shieldedge.sms_detector import SAFE_SENDER_NUMBERS, UPI_PATTERN, URL_PATTERN
from shieldedge.url_detector import (ALL_OFFICIAL, SHARED_HOSTING, SHORTENER_DOMAINS, normalise_url, official_brand,
                                     split_host)

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.environ.get("SHIELDEDGE_HOUSEHOLD") or os.path.join(BASE, "models", "local", "household_scams.json")
SIGNAL = "Contains a {kind} that this household reported as a scam before"
_lock = threading.Lock()


def contact_points(text: str) -> list:
    """[(kind, value)] scammer contact points in a message: mobiles, UPI IDs, link domains."""
    text = str(text)
    out = []
    for m in LOOSE_PHONE.finditer(text):
        digits = "".join(ch for ch in m.group(0) if ch.isdigit())[-10:]
        if not SAFE_SENDER_NUMBERS.search(m.group(0)):
            out.append(("phone number", digits))
    for m in UPI_PATTERN.finditer(text):
        out.append(("UPI ID", m.group(0).lower()))
    for m in URL_PATTERN.finditer(text):
        token = m.group(0).rstrip(".,)")
        if "@" in token:
            continue
        host = normalise_url(token)["host"]
        # a shared site (bit.ly, Google Forms, WhatsApp) says nothing about who sent the link
        if host and not official_brand(host) and not _shared(host):
            out.append(("link", host))
    return list(dict.fromkeys(out))


def _shared(host: str) -> bool:
    host = host.removeprefix("www.")
    return (host in SHORTENER_DOMAINS or host in SHARED_HOSTING or host in ("wa.me", "forms.gle", "t.me")
            or split_host(host)[0] in ALL_OFFICIAL)


class HouseholdList:
    def __init__(self, path: str = None):
        self.path = path or DEFAULT_PATH
        try:
            data = json.load(open(self.path))
            self.salt, self.hashes = data["salt"], dict(data["hashes"])
        except (OSError, ValueError, KeyError, TypeError):
            self.salt, self.hashes = secrets.token_hex(16), {}

    def _h(self, kind: str, value: str) -> str:
        return hashlib.sha256(f"{self.salt}|{kind}|{value}".encode()).hexdigest()

    def remember(self, text: str) -> int:
        """Add a confirmed scam's contact points; returns how many were new."""
        new = 0
        with _lock:
            for kind, value in contact_points(text):
                h = self._h(kind, value)
                if h not in self.hashes:
                    self.hashes[h] = kind
                    new += 1
            if new:
                self._save()
        return new

    def forget(self, text: str) -> int:
        """Remove a genuine message's contact points (they were reported by mistake); returns how many."""
        with _lock:
            gone = [self.hashes.pop(self._h(k, v), None) for k, v in contact_points(text)]
            if any(gone):
                self._save()
        return sum(g is not None for g in gone)

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"salt": self.salt, "hashes": self.hashes}, fh)
        os.replace(tmp, self.path)

    def matches(self, text: str) -> list:
        """Signals for contact points already reported by this household."""
        kinds = [kind for kind, value in contact_points(text) if self._h(kind, value) in self.hashes]
        return [SIGNAL.format(kind=k) for k in dict.fromkeys(kinds)]

    def __len__(self):
        return len(self.hashes)


def apply(det: dict, signals: list, scam_threshold_verdict: str) -> dict:
    """Raise a detection to a scam/phishing verdict when the household list matched."""
    if not signals:
        return det
    det = dict(det)
    det["signals"] = signals + [s for s in det.get("signals", []) if s not in signals]
    det["verdict"] = scam_threshold_verdict
    det["confidence"] = max(float(det.get("confidence", 0)) if det.get("verdict") != "SAFE" else 0.0, 0.95)
    return det
