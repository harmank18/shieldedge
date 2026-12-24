"""
What ShieldEdge stopped, for the family's home safety screen.

A small rolling log on the device (models/local/family_events.json, mode 600): blocked links, home
network alerts, messages that turned out to be scams, warnings shown by the companion app. Each event
keeps only its kind, the device address, a short detail (a domain, a masked number or a type, never
the message text) and the time. Families can name devices ("Papa's phone").
"""

import json
import os
import threading
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEEP = 300
BLOCKED_KINDS = {"blocked"}
WARNED_KINDS = {"checked_scam", "app_warning"}
HOME_KINDS = {"port_scan", "host_sweep", "dns", "beacon", "flow"}


class FamilyEvents:
    def __init__(self, directory: str = None):
        directory = directory or os.environ.get("SHIELDEDGE_FAMILY_STATE") or os.path.join(BASE, "models", "local")
        self.path = os.path.join(directory, "family_events.json")
        self.names_path = os.path.join(directory, "family_devices.json")
        self.lock = threading.Lock()
        self.events = self._load(self.path, [])
        self.names = self._load(self.names_path, {})
        self.allowed_path = os.path.join(directory, "family_allowed_sites.json")
        self.allowed = set(self._load(self.allowed_path, []))

    @staticmethod
    def _load(path, default):
        try:
            return json.load(open(path, encoding="utf-8"))
        except (OSError, ValueError):
            return default

    @staticmethod
    def _save(path, data):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.replace(tmp, path)

    def add(self, kind: str, device: str, detail: str = "", ts: float = None):
        ev = {"ts": ts or time.time(), "kind": str(kind)[:20], "device": str(device)[:45], "detail": str(detail)[:80]}
        with self.lock:
            self.events.append(ev)
            self.events = self.events[-KEEP:]
            self._save(self.path, self.events)
        return ev

    def forget(self, kind: str, device: str, stamps: list):
        """Drop events that were folded into a later one (single-connection cards absorbed by a scan card)."""
        stamps = set(stamps)
        with self.lock:
            keep = [e for e in self.events if not (e["kind"] == kind and e["device"] == device and e["ts"] in stamps)]
            if len(keep) != len(self.events):
                self.events = keep
                self._save(self.path, self.events)

    def name(self, device: str, name: str):
        with self.lock:
            name = " ".join(str(name).split())[:30]
            if name:
                self.names[str(device)[:45]] = name
            else:
                self.names.pop(str(device)[:45], None)
            self._save(self.names_path, self.names)

    def save_allowed(self, sites):
        """Websites the family unblocked (kept across restarts)."""
        with self.lock:
            self.allowed = set(sites)
            self._save(self.allowed_path, sorted(self.allowed))

    def summary(self, days: int = 7, limit: int = 20, now: float = None) -> dict:
        now = now or time.time()
        with self.lock:
            recent = [e for e in self.events if e["ts"] >= now - days * 86400]
            last_day = [e for e in recent if e["ts"] >= now - 86400]
            timeline = [dict(e, name=self.names.get(e["device"], "")) for e in reversed(self.events[-limit:])]
        return {"week": {"blocked": sum(e["kind"] in BLOCKED_KINDS for e in recent),
                         "warned": sum(e["kind"] in WARNED_KINDS for e in recent),
                         "home_alerts": sum(e["kind"] in HOME_KINDS for e in recent)},
                "today": len(last_day), "timeline": timeline, "names": dict(self.names)}
