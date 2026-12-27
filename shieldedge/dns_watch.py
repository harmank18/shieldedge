"""
DNS watch: warn the family when any device at home looks up a phishing domain.

The live guardian hands every plain DNS query (UDP port 53) it sees to this module. Each new name is
checked once with the URL detector and remembered for six hours. Domain names alone carry little
context, so only strong results raise an alert (url_detector.dns_alert_worthy: a PHISHING verdict plus a
cheap scam TLD, free hosting, or a brand name with extra hyphenated words). Measured on lists written
for this purpose: 0 of 64 and 1 of 62 everyday hostnames flagged (the one, cred.club, is now on the
official list), 32 of 32 scam domains caught.

Limits: lookups sent over encrypted DNS (DNS-over-TLS "Private DNS", DNS-over-HTTPS) are invisible, and
the Pi sees other devices' lookups only when it is their access point or DNS server (docs/HOME_SETUP.md).
"""

import time

from shieldedge.url_detector import dns_alert_worthy

SKIP_SUFFIXES = (".local", ".lan", ".home", ".arpa", ".internal", ".localdomain")
REMEMBER_S = 6 * 3600


class DnsWatch:
    def __init__(self, url_det, clock=time.time):
        self.url_det = url_det
        self.seen = {}          # name -> time it was checked
        self.clock = clock

    def check(self, src: str, name: str, ts: float = None) -> list:
        name = name.lower().rstrip(".")
        if "." not in name or name.endswith(SKIP_SUFFIXES) or len(name) > 253:
            return []
        now = self.clock() if ts is None else ts
        if now - self.seen.get(name, -1e18) < REMEMBER_S:
            return []
        self.seen[name] = now
        if len(self.seen) > 50_000:  # keep memory bounded on a busy network
            for k in sorted(self.seen, key=self.seen.get)[:10_000]:
                del self.seen[k]
        res = self.url_det.predict(f"https://{name}/")
        if not dns_alert_worthy(res):
            return []
        det = dict(res)
        det["signals"] = [f"A device on your network ({src}) looked up {name}"] + list(res["signals"])
        det.update(kind="dns", src=src, target=name, ts=now, flow_summary=f"{src} looked up {name}")
        return [det]
