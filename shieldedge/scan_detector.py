"""
Per-host scan detector for ShieldEdge.

The kNN flow model scores flows one at a time and was trained on 2017 traffic, so it can
miss a scan whose individual flows look ordinary. A scan is visible only across flows:
one device trying many ports on one machine (port scan) or the same port on many machines
(network sweep) within a short window. This detector keeps a sliding window per source
and raises one alert per (source, target) when a threshold is crossed.

It works on flow records from shieldedge/flow_meter.py (CICFlowMeter column names), either
streaming (`add_flow`, for live capture) or on a whole capture (`scan_alerts`).

False-alarm controls:
  * TCP flows count only if they contain a SYN (the capture saw the connection start, so the
    flow's direction - who initiated - is known). Mid-stream flows from a capture that began
    during a download would otherwise look like a server "scanning" the client's ports.
  * UDP flows to ephemeral ports (>= 49152) are ignored (they are replies, not probes).
  * A sweep counts only *failed* attempts (no reply, or reset with no data back): a browser
    talks to dozens of servers on port 443 within a minute, but those connections succeed.
"""

from collections import defaultdict, deque

WINDOW_S = 60.0
PORT_THRESHOLD = 15    # distinct ports on one target
SWEEP_THRESHOLD = 15   # distinct targets with failed attempts on one port
EPHEMERAL = 49152


def _failed(row) -> bool:
    no_reply = int(row.get("Total Bwd packets", 0) or 0) == 0
    reset_no_data = int(row.get("RST Flag Count", 0) or 0) > 0 and int(row.get("Total Length of Bwd Packet", 0) or 0) == 0
    return no_reply or reset_no_data


def _counts(row) -> bool:
    proto = int(row.get("Protocol", 0) or 0)
    if proto == 6:
        return int(row.get("SYN Flag Count", 0) or 0) > 0
    if proto == 17:
        return int(row.get("Dst Port", 0) or 0) < EPHEMERAL
    return False


def _confidence(n: int, threshold: int) -> float:
    return round(min(0.99, 0.6 + 0.4 * min(1.0, n / (4.0 * threshold))), 3)


class ScanDetector:
    def __init__(self, window_s: float = WINDOW_S, port_threshold: int = PORT_THRESHOLD,
                 sweep_threshold: int = SWEEP_THRESHOLD):
        self.window_s = window_s
        self.port_threshold = port_threshold
        self.sweep_threshold = sweep_threshold
        self.events = defaultdict(deque)  # src -> deque[(ts, dst, port, failed)]
        self.alerted = {}                 # (kind, src, target) -> last alert ts
        self._seen = 0

    def _trim(self, q: deque, now: float):
        while q and q[0][0] < now - self.window_s:
            q.popleft()

    def add_flow(self, row) -> list:
        """Feed one flow record (dict-like, CIC column names). Returns new alerts (usually none)."""
        if not _counts(row):
            return []
        src, dst = str(row["Src IP"]), str(row["Dst IP"])
        port, ts = int(row["Dst Port"]), float(row["Timestamp"])
        q = self.events[src]
        q.append((ts, dst, port, _failed(row)))
        self._trim(q, ts)
        self._seen += 1
        if self._seen % 5000 == 0:
            self._prune(ts)

        alerts = []
        ports_on_dst = {p for _, d, p, _f in q if d == dst}
        if len(ports_on_dst) >= self.port_threshold:
            failed = sum(1 for _, d, _p, f in q if d == dst and f)
            total = sum(1 for _, d, _p, _f in q if d == dst)
            alerts += self._alert("port_scan", src, dst, ts, len(ports_on_dst), self.port_threshold, failed, total)
        failed_dsts = {d for _, d, p, f in q if p == port and f}
        if len(failed_dsts) >= self.sweep_threshold:
            alerts += self._alert("host_sweep", src, f"port {port}", ts, len(failed_dsts), self.sweep_threshold,
                                  len(failed_dsts), len({d for _, d, p, _f in q if p == port}))
        return alerts

    def _prune(self, now: float):
        """Forget sources and alerts older than the window (long live runs see many addresses)."""
        for src in [s for s, q in self.events.items() if not q or q[-1][0] < now - self.window_s]:
            del self.events[src]
        for key in [k for k, t in self.alerted.items() if t < now - 2 * self.window_s]:
            del self.alerted[key]

    def _alert(self, kind, src, target, ts, n, threshold, failed, total) -> list:
        key = (kind, src, target)
        last = self.alerted.get(key)
        if last is not None and ts - last < self.window_s:
            self.alerted[key] = ts  # still the same scan: extend it, don't alert again
            return []
        self.alerted[key] = ts
        window = f"{self.window_s:.0f}"
        if kind == "port_scan":
            signals = [f"One device ({src}) tried {n} different ports on {target} within {window} s, typical of a port scan"]
            summary = f"{src} -> {target}: {n} ports in {window} s"
        else:
            port = target.split()[-1]
            signals = [f"One device ({src}) tried port {port} on {n} different devices within {window} s, typical of a network sweep"]
            summary = f"{src} -> {n} hosts on port {port} in {window} s"
        if total and failed / total >= 0.7:
            signals.append(f"{failed} of {total} of these connection attempts were refused or unanswered")
        return [{"input_type": "NETWORK_FLOW", "input": summary, "flow_summary": summary, "verdict": "ANOMALY",
                 "confidence": _confidence(n, threshold), "signals": signals, "kind": kind, "src": src,
                 "target": target, "count": n, "ts": ts}]


def scan_alerts(flows, **kwargs) -> list:
    """Alerts for a whole capture (a DataFrame from flow_meter.pcap_to_flows), in time order."""
    det = ScanDetector(**kwargs)
    if flows is None or len(flows) == 0:
        return []
    alerts = []
    for row in flows.sort_values("Timestamp").to_dict("records"):
        alerts += det.add_flow(row)
    return alerts
