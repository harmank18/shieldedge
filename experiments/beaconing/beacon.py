"""
Prototype: beaconing detection on flow records (Src IP, Dst IP, Dst Port, Protocol, Timestamp, bytes).

Malware on a home device (camera, TV, phone) often "calls home" to its controller at a steady
interval. For each (source, destination, port) series we measure:
  n          number of connections in the window
  period     median gap between connection starts
  cv         coefficient of variation of the gaps (std / mean): low = clockwork regular
  bytes_cv   variation of the bytes per connection: beacons are often the same size
  fan_in     how many home devices talk to this destination (C2 servers are usually contacted by one)
A series is a *candidate* when n >= MIN_N, 10 s <= period <= 1 h and cv < MAX_CV.
"""
from collections import defaultdict
import statistics

MIN_N, MAX_CV, MIN_PERIOD, MAX_PERIOD = 8, 0.15, 10.0, 3600.0
WELL_KNOWN_PERIODIC = {123: "NTP time sync", 53: "DNS", 5353: "mDNS", 1900: "SSDP"}


def series(flows):
    s = defaultdict(list)
    for r in flows:
        s[(r["Src IP"], r["Dst IP"], int(r["Dst Port"]))].append(r)
    return s


def candidates(flows, ignore_well_known=True, require_single_device=False):
    fan_in = defaultdict(set)
    for r in flows:
        fan_in[r["Dst IP"]].add(r["Src IP"])
    out = []
    for (src, dst, port), rows in series(flows).items():
        if ignore_well_known and port in WELL_KNOWN_PERIODIC:
            continue
        rows.sort(key=lambda r: r["Timestamp"])
        if len(rows) < MIN_N:
            continue
        gaps = [b["Timestamp"] - a["Timestamp"] for a, b in zip(rows, rows[1:])]
        mean = statistics.fmean(gaps)
        if mean <= 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        period = statistics.median(gaps)
        sizes = [r["bytes"] for r in rows]
        bytes_cv = statistics.pstdev(sizes) / max(1.0, statistics.fmean(sizes))
        if not (MIN_PERIOD <= period <= MAX_PERIOD and cv < MAX_CV):
            continue
        if require_single_device and len(fan_in[dst]) > 1:
            continue
        out.append({"src": src, "dst": dst, "port": port, "n": len(rows), "period_s": round(period, 1),
                    "cv": round(cv, 3), "bytes_cv": round(bytes_cv, 3), "fan_in": len(fan_in[dst])})
    return out
