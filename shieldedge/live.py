"""
Live network guardian: packets in, verdicts out, as flows finish.

Reads a pcap byte stream (what `tcpdump -U -w -` writes) and runs it through the flow meter,
the kNN flow model and the per-host scan detector. Flows are closed on packet time (FIN/RST,
or idle/flow timeouts) and scored in one batch every `tick` seconds of capture time (at most
~1 s of extra delay), so a recorded capture
streamed through stdin behaves exactly like a live interface - which is how this is tested.

Sources (shieldedge.py --live SOURCE):
  -            stdin, e.g.  sudo tcpdump -i wlan0 -U -w - | python shieldedge.py --live -
  a file/FIFO  a recorded .pcap, or a named pipe tcpdump writes into
  an iface     e.g. wlan0: ShieldEdge starts `tcpdump -i wlan0 -U -n -w -` itself; this needs capture
               rights for tcpdump (sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)")
Nothing is sent anywhere: packets are read, summarised into flow statistics and dropped.
"""

import os
import shutil
import subprocess

import dpkt

from shieldedge.flow_meter import FlowMeter, _addr, _ip_from_frame, flows_to_frame
from shieldedge.scan_detector import ScanDetector


class LiveGuardian:
    def __init__(self, net_det, on_flow=None, on_alert=None, tick: float = 1.0, scan: ScanDetector = None,
                 beacon=None, dns=None):
        self.net_det = net_det
        self.meter = FlowMeter()
        self.scan = scan or ScanDetector()
        self.beacon = beacon  # optional BeaconDetector (needs a learned baseline)
        self.dns = dns        # optional DnsWatch: phishing domains looked up by devices at home
        self.on_flow = on_flow or (lambda r: None)      # called for every scored flow
        self.on_alert = on_alert or (lambda a: None)    # called for every scan/sweep alert
        self.tick = tick
        self.stats = {"packets": 0, "flows": 0, "flagged": 0, "scan_alerts": 0, "dns_queries": 0, "dns_alerts": 0}

    def _process(self, flows):
        if not flows:
            return
        frame = flows_to_frame(sorted(flows, key=lambda f: f.first_ts))
        for r in self.net_det._score_pcap_flows(frame, "live"):
            self.stats["flows"] += 1
            self.stats["flagged"] += r["verdict"] != "SAFE"
            self.on_flow(r)
        for row in frame.to_dict("records"):
            alerts = self.scan.add_flow(row) + (self.beacon.add_flow(row) if self.beacon else [])
            for a in alerts:
                self.stats["scan_alerts"] += 1
                self.on_alert(a)

    def _dns(self, ip, ts):
        udp = ip.data
        if not isinstance(udp, dpkt.udp.UDP) or udp.dport != 53:
            return
        try:
            msg = dpkt.dns.DNS(udp.data)
        except (dpkt.UnpackError, IndexError, ValueError):
            return
        if msg.qr != dpkt.dns.DNS_Q:
            return
        src = _addr(ip)[0]
        for q in msg.qd[:4]:
            self.stats["dns_queries"] += 1
            for a in self.dns.check(src, q.name, ts):
                self.stats["dns_alerts"] += 1
                self.on_alert(a)

    def run(self, stream) -> dict:
        """Consume a pcap byte stream until it ends (or Ctrl+C); returns counters."""
        reader = dpkt.pcap.Reader(stream)
        linktype = reader.datalink()
        last_tick = None
        try:
            for ts, buf in reader:
                ts = float(ts)
                self.stats["packets"] += 1
                ip = _ip_from_frame(buf, linktype)
                if ip is not None:
                    self.meter.add_packet(ts, ip)
                    if self.dns is not None:
                        self._dns(ip, ts)
                if last_tick is None:
                    last_tick = ts
                if ts - last_tick >= self.tick:
                    # Score finished flows once per tick, in one batch: per-flow calls into the
                    # model cost ~20 ms each and capped live mode at a few hundred packets/s.
                    self.meter.expire(ts)
                    self._process(self.meter.pop_finished())
                    last_tick = ts
        except KeyboardInterrupt:
            pass
        except (dpkt.NeedData, ValueError):  # stream cut mid-packet (capture stopped)
            pass
        self._process(self.meter.flush())
        return self.stats


def open_source(source: str):
    """Return (binary stream, process or None) for '-', a file/FIFO path, or an interface name."""
    import sys

    if source == "-":
        return sys.stdin.buffer, None
    if os.path.exists(source):
        return open(source, "rb"), None
    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        raise SystemExit("tcpdump is not installed (sudo apt install tcpdump), or pipe a capture into --live -")
    proc = subprocess.Popen([tcpdump, "-i", source, "-U", "-n", "-w", "-"], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    return proc.stdout, proc


def capture_error_hint(proc) -> str:
    """Explain a failed tcpdump start (usually missing capture rights)."""
    err = proc.stderr.read().decode(errors="replace").strip() if proc and proc.stderr else ""
    hint = ("tcpdump could not capture. Give it capture rights once:\n"
            "  sudo setcap cap_net_raw,cap_net_admin=eip \"$(command -v tcpdump)\"\n"
            "or pipe a capture in:  sudo tcpdump -i <iface> -U -w - | python shieldedge.py --live -")
    return f"{err}\n{hint}" if err else hint
