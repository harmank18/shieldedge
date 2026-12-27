"""
Beaconing detection: a device that suddenly starts "calling home" like clockwork.

Malware on a camera, TV or phone often contacts its controller at a steady interval. Regularity
alone is a poor alarm (push notifications, TV telemetry and sync clients are regular too; see
experiments/beaconing on harman-experiments), so a series only raises an alert when it is:
  * regular:  8+ connections, median gap 10 s - 1 h, gap variation (CV) below 0.15;
  * private:  this destination is used by a single device on the home network;
  * new:      the (device, destination, port) series was not seen while the baseline was learned;
  * not a well-known periodic service (NTP, DNS, mDNS, SSDP).
It therefore needs a learned network baseline (shieldedge/baseline.py) and is off by default
(--beacons). Synthetic tests only so far; validate on real 1-2 hour home captures before relying on it.
"""

import statistics
from collections import defaultdict, deque

MIN_N, MAX_CV, MIN_PERIOD, MAX_PERIOD = 8, 0.15, 10.0, 3600.0
HISTORY = 24                   # connection starts kept per series
REALERT_S = 6 * 3600           # the same series alerts at most every 6 hours
WELL_KNOWN_PERIODIC = {123, 53, 5353, 1900, 67, 68}


FORGET_S = 2 * MAX_PERIOD       # a series silent for longer than two of the longest periods cannot be a beacon


def series_key(row) -> str:
    return f"{row['Src IP']}|{row['Dst IP']}|{int(row['Dst Port'])}"


class BeaconDetector:
    def __init__(self, known_series=()):
        self.known = set(known_series)
        self.starts = defaultdict(lambda: deque(maxlen=HISTORY))
        self.users = defaultdict(set)      # destination -> devices using it
        self.user_seen = {}                # destination -> last time it was used
        self.alerted = {}
        self._adds = 0

    def _prune(self, now: float):
        """Forget series and destinations not seen for FORGET_S (a 24/7 device must not grow without bound)."""
        for key in [k for k, q in self.starts.items() if not q or q[-1] < now - FORGET_S]:
            del self.starts[key]
        for dst in [d for d, t in self.user_seen.items() if t < now - FORGET_S]:
            del self.user_seen[dst]
            self.users.pop(dst, None)
        for key in [k for k, t in self.alerted.items() if t < now - REALERT_S]:
            del self.alerted[key]

    def add_flow(self, row) -> list:
        port = int(row["Dst Port"])
        if port in WELL_KNOWN_PERIODIC:
            return []
        src, dst, ts = str(row["Src IP"]), str(row["Dst IP"]), float(row["Timestamp"])
        self.users[dst].add(src)
        self.user_seen[dst] = ts
        self._adds += 1
        if self._adds % 5000 == 0:
            self._prune(ts)
        key = series_key(row)
        q = self.starts[key]
        q.append(ts)
        if key in self.known or len(q) < MIN_N or len(self.users[dst]) > 1:
            return []
        gaps = [b - a for a, b in zip(q, list(q)[1:])]
        mean = statistics.fmean(gaps)
        if mean <= 0:
            return []
        cv = statistics.pstdev(gaps) / mean
        period = statistics.median(gaps)
        if not (MIN_PERIOD <= period <= MAX_PERIOD and cv < MAX_CV):
            return []
        if ts - self.alerted.get(key, -1e18) < REALERT_S:
            return []
        self.alerted[key] = ts
        summary = f"{src} -> {dst}:{port} every {period:.0f} s"
        return [{"input_type": "NETWORK_FLOW", "input": summary, "flow_summary": summary, "verdict": "ANOMALY",
                 "confidence": round(min(0.95, 0.7 + (MAX_CV - cv)), 3), "kind": "beacon", "src": src,
                 "target": f"{dst}:{port}", "count": len(q), "ts": ts,
                 "signals": [f"Device {src} contacts {dst}:{port} every {period:.0f} s like clockwork, new since the baseline",
                             "Malware often calls its controller at a fixed interval"]}]


def known_series_from(flows) -> list:
    """Every (device, destination, port) series in a baseline capture."""
    return sorted({series_key(r) for r in flows.to_dict("records")}) if len(flows) else []
