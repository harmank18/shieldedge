"""
Packet capture (.pcap) -> CICFlowMeter-style bidirectional flows.

Produces the CIC-IDS-2017 column names that network_detector.cic_to_features() already maps,
so live or recorded traffic goes through exactly the same model path as the --flows CSVs.

Conventions follow CICFlowMeter as used for CIC-IDS-2017:
- a flow is keyed by the 5-tuple and is bidirectional; "forward" is the direction of its first packet;
- packet lengths are transport *payload* bytes;
- durations and inter-arrival times are in microseconds;
- a flow ends on RST, once both sides have sent FIN (after FIN_GRACE seconds, so the closing ACK
  stays in the flow, or at once if a new SYN reuses the ports), or after FLOW_TIMEOUT seconds since
  its first packet (and IDLE_TIMEOUT seconds without packets). CICFlowMeter ends a flow at the
  first FIN, which leaves the peer's FIN/ACK as a separate 2-3 packet "flow"; those fragments
  looked anomalous to the model, so they are kept in their session here. In live capture an
  unanswered SYN-only flow is closed after SYN_TIMEOUT so scans of filtered ports are seen quickly;
- the initial forward TCP window is -1 for non-TCP flows.

Reading a pcap needs no special privileges. Only TCP and UDP over IPv4/IPv6 are counted.
"""
import socket
import struct
from dataclasses import dataclass, field

import dpkt
import pandas as pd

FLOW_TIMEOUT = 120.0   # seconds, CICFlowMeter default activity timeout
IDLE_TIMEOUT = 60.0    # seconds without packets before a flow is closed
FIN_GRACE = 1.0        # seconds after both FINs before the flow is closed (catches the last ACK)
SYN_TIMEOUT = 5.0      # an unanswered SYN-only flow is closed after this (probe to a filtered port or absent host)

# pcap link-layer types we can decode
DLT_EN10MB, DLT_RAW, DLT_RAW_ALT, DLT_LINUX_SLL, DLT_LINUX_SLL2 = 1, 101, 12, 113, 276

CIC_COLUMN_ORDER = [
    "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp", "Flow Duration",
    "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet", "Total Length of Bwd Packet",
    "Fwd Packet Length Mean", "Bwd Packet Length Mean", "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "FWD Init Win Bytes",
]


@dataclass
class _Flow:
    src: str
    sport: int
    dst: str
    dport: int
    proto: int
    first_ts: float
    last_ts: float
    fwd_pkts: int = 0
    bwd_pkts: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    flags: dict = field(default_factory=lambda: {"F": 0, "S": 0, "R": 0, "P": 0, "A": 0})
    init_win: int = -1
    closed: bool = False      # RST seen: finished now
    fin_fwd: bool = False
    fin_bwd: bool = False

    @property
    def fin_done(self) -> bool:
        return self.fin_fwd and self.fin_bwd

    def add(self, ts: float, forward: bool, payload: int, tcp=None):
        if forward:
            self.fwd_pkts += 1
            self.fwd_bytes += payload
        else:
            self.bwd_pkts += 1
            self.bwd_bytes += payload
        self.last_ts = ts
        if tcp is not None:
            f = tcp.flags
            self.flags["F"] += bool(f & dpkt.tcp.TH_FIN)
            self.flags["S"] += bool(f & dpkt.tcp.TH_SYN)
            self.flags["R"] += bool(f & dpkt.tcp.TH_RST)
            self.flags["P"] += bool(f & dpkt.tcp.TH_PUSH)
            self.flags["A"] += bool(f & dpkt.tcp.TH_ACK)
            if forward and self.fwd_pkts == 1:
                self.init_win = tcp.win
            if f & dpkt.tcp.TH_FIN:
                if forward:
                    self.fin_fwd = True
                else:
                    self.fin_bwd = True
            if f & dpkt.tcp.TH_RST:
                self.closed = True

    def row(self) -> dict:
        n = self.fwd_pkts + self.bwd_pkts
        dur_s = max(self.last_ts - self.first_ts, 0.0)
        dur_us = dur_s * 1e6
        total_bytes = self.fwd_bytes + self.bwd_bytes
        return {
            "Src IP": self.src, "Src Port": self.sport, "Dst IP": self.dst, "Dst Port": self.dport,
            "Protocol": self.proto, "Timestamp": self.first_ts, "Flow Duration": dur_us,
            "Total Fwd Packet": self.fwd_pkts, "Total Bwd packets": self.bwd_pkts,
            "Total Length of Fwd Packet": self.fwd_bytes, "Total Length of Bwd Packet": self.bwd_bytes,
            "Fwd Packet Length Mean": self.fwd_bytes / self.fwd_pkts if self.fwd_pkts else 0.0,
            "Bwd Packet Length Mean": self.bwd_bytes / self.bwd_pkts if self.bwd_pkts else 0.0,
            # CICFlowMeter divides by the duration in seconds; a single-packet flow has duration 0
            "Flow Bytes/s": total_bytes / dur_s if dur_s > 0 else 0.0,
            "Flow Packets/s": n / dur_s if dur_s > 0 else 0.0,
            "Flow IAT Mean": dur_us / (n - 1) if n > 1 else 0.0,
            "FIN Flag Count": self.flags["F"], "SYN Flag Count": self.flags["S"],
            "RST Flag Count": self.flags["R"], "PSH Flag Count": self.flags["P"],
            "ACK Flag Count": self.flags["A"], "FWD Init Win Bytes": self.init_win,
        }


def _ip_from_frame(buf: bytes, linktype: int):
    """Return a dpkt IP/IP6 object for one captured frame, or None."""
    try:
        if linktype == DLT_EN10MB:
            eth = dpkt.ethernet.Ethernet(buf)
            data = eth.data
            return data if isinstance(data, (dpkt.ip.IP, dpkt.ip6.IP6)) else None
        if linktype == DLT_LINUX_SLL:
            proto, payload = struct.unpack("!H", buf[14:16])[0], buf[16:]
        elif linktype == DLT_LINUX_SLL2:
            proto, payload = struct.unpack("!H", buf[0:2])[0], buf[20:]
        elif linktype in (DLT_RAW, DLT_RAW_ALT):
            proto = 0x86DD if buf and buf[0] >> 4 == 6 else 0x0800
            payload = buf
        else:
            return None
        if proto == 0x0800:
            return dpkt.ip.IP(payload)
        if proto == 0x86DD:
            return dpkt.ip6.IP6(payload)
    except (dpkt.UnpackError, struct.error, IndexError):
        return None
    return None


def _addr(ip) -> str:
    fam = socket.AF_INET6 if isinstance(ip, dpkt.ip6.IP6) else socket.AF_INET
    return socket.inet_ntop(fam, ip.src), socket.inet_ntop(fam, ip.dst)


class FlowMeter:
    """Incremental flow builder: feed packets with add_packet(), collect finished flows."""

    def __init__(self, flow_timeout: float = FLOW_TIMEOUT, idle_timeout: float = IDLE_TIMEOUT):
        self.flow_timeout = flow_timeout
        self.idle_timeout = idle_timeout
        self.active = {}
        self.finished = []

    def add_packet(self, ts: float, ip) -> None:
        t = ip.data
        if isinstance(t, dpkt.tcp.TCP):
            proto, tcp = 6, t
        elif isinstance(t, dpkt.udp.UDP):
            proto, tcp = 17, None
        else:
            return
        src, dst = _addr(ip)
        fkey = (src, t.sport, dst, t.dport, proto)
        rkey = (dst, t.dport, src, t.sport, proto)
        key, forward = (fkey, True) if fkey in self.active else ((rkey, False) if rkey in self.active else (fkey, True))
        flow = self.active.get(key)
        new_syn = tcp is not None and tcp.flags & dpkt.tcp.TH_SYN and not tcp.flags & dpkt.tcp.TH_ACK
        if flow is not None and (ts - flow.first_ts > self.flow_timeout or ts - flow.last_ts > self.idle_timeout
                                 or (flow.fin_done and (new_syn or ts - flow.last_ts > FIN_GRACE))):
            self.finished.append(self.active.pop(key))
            flow, key, forward = None, fkey, True
        if flow is None:
            flow = _Flow(src, t.sport, dst, t.dport, proto, ts, ts)
            self.active[key] = flow
        flow.add(ts, forward, len(t.data), tcp)
        if flow.closed:
            self.finished.append(self.active.pop(key))

    def expire(self, now: float) -> None:
        """Close flows that have timed out at time `now` (used by live capture)."""
        for key in [k for k, f in self.active.items()
                    if now - f.first_ts > self.flow_timeout or now - f.last_ts > self.idle_timeout
                    or (f.fin_done and now - f.last_ts > FIN_GRACE)
                    or (f.proto == 6 and f.bwd_pkts == 0 and f.flags["S"] and now - f.last_ts > SYN_TIMEOUT)]:
            self.finished.append(self.active.pop(key))

    def pop_finished(self) -> list:
        out, self.finished = self.finished, []
        return out

    def flush(self) -> list:
        """Close every active flow (end of a pcap) and return all finished flows."""
        self.finished.extend(self.active.values())
        self.active = {}
        return self.pop_finished()


def flows_to_frame(flows) -> pd.DataFrame:
    return pd.DataFrame([f.row() for f in flows], columns=CIC_COLUMN_ORDER)


def pcap_to_flows(path: str) -> pd.DataFrame:
    """Read a .pcap/.pcapng file and return one CICFlowMeter-style row per flow."""
    meter = FlowMeter()
    with open(path, "rb") as fh:
        try:
            reader = dpkt.pcap.Reader(fh)
        except ValueError:
            fh.seek(0)
            reader = dpkt.pcapng.Reader(fh)
        linktype = reader.datalink()
        for ts, buf in reader:
            ip = _ip_from_frame(buf, linktype)
            if ip is not None:
                meter.add_packet(float(ts), ip)
    return flows_to_frame(sorted(meter.flush(), key=lambda f: f.first_ts))
