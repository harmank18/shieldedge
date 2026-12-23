"""
Scam shield: stop scam links at the moment someone taps them, on every device at home.

People tap the link in an SMS or WhatsApp message before checking anything. The shield makes the
ShieldEdge device the home's DNS server (set it as the DNS server in the router's DHCP settings, or
use the access-point setup, which does it automatically). Every name lookup is checked once with the
URL detector (domain-level rule, url_detector.dns_alert_worthy) and cached:
  * normal names are forwarded to the upstream resolver (the router or the ISP, exactly as before);
  * phishing domains are answered with the ShieldEdge device's own address, so the scam site never
    loads: plain http links show a "blocked by ShieldEdge" page served by the family page, https links
    fail to connect. Every block raises an alert on the family phones.

The shield adds no new destination: lookups go to the same resolver the home used anyway.
Limits: encrypted DNS (Android "Private DNS", browser DNS-over-HTTPS) bypasses it; outside the home
Wi-Fi it does not apply. A family member can unblock a name from the family page if it was wrong.
"""

import os
import socket
import socketserver
import threading
import time

import dpkt

from shieldedge.url_detector import dns_alert_worthy

QTYPES = {dpkt.dns.DNS_A: "A", dpkt.dns.DNS_AAAA: "AAAA", 65: "HTTPS"}
CACHE_S = 6 * 3600
UPSTREAM_TIMEOUT = 2.0
BLOCK_TTL = 60


class DnsShield:
    def __init__(self, url_det, upstream: str = "192.168.1.1", upstream_port: int = 53, block_ip: str = "0.0.0.0",
                 on_block=None, allow=()):
        self.url_det = url_det
        self.upstream = (upstream, upstream_port)
        self.block_ip = block_ip
        self.on_block = on_block or (lambda det: None)
        self.allow = {a.lower().rstrip(".") for a in allow}
        self.verdicts = {}  # name -> (blocked: bool, result, time)
        self.stats = {"queries": 0, "blocked": 0, "forwarded": 0, "upstream_errors": 0}
        self.lock = threading.Lock()

    # ------------------------------------------------------------------ decision
    def check(self, name: str):
        """(blocked, url_result) for a looked-up name, cached for CACHE_S."""
        name = name.lower().rstrip(".")
        now = time.time()
        with self.lock:
            hit = self.verdicts.get(name)
            if hit and now - hit[2] < CACHE_S:
                return hit[0], hit[1]
        if "." not in name or name in self.allow or name.endswith((".local", ".lan", ".home", ".arpa")):
            blocked, res = False, None
        else:
            res = self.url_det.predict(f"https://{name}/")
            blocked = dns_alert_worthy(res)
        with self.lock:
            self.verdicts[name] = (blocked, res, now)
            if len(self.verdicts) > 50_000:
                for k in sorted(self.verdicts, key=lambda k: self.verdicts[k][2])[:10_000]:
                    del self.verdicts[k]
        return blocked, res

    def unblock(self, name: str):
        name = name.lower().rstrip(".")
        with self.lock:
            self.allow.add(name)
            self.verdicts.pop(name, None)

    # ------------------------------------------------------------------ DNS handling
    def handle(self, data: bytes, client: str) -> bytes:
        try:
            q = dpkt.dns.DNS(data)
        except (dpkt.UnpackError, IndexError, ValueError):
            return b""
        if q.qr != dpkt.dns.DNS_Q or not q.qd:
            return b""
        self.stats["queries"] += 1
        question = q.qd[0]
        blocked, res = self.check(question.name)
        if blocked:
            self.stats["blocked"] += 1
            self._alert(client, question.name, res)
            return self._blocked_answer(q)
        return self._forward(data, q)

    def _blocked_answer(self, q) -> bytes:
        r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, opcode=q.opcode, rd=q.rd, ra=1, rcode=dpkt.dns.DNS_RCODE_NOERR,
                         qd=q.qd, an=[])
        question = q.qd[0]
        if question.type == dpkt.dns.DNS_A:  # AAAA/HTTPS get an empty answer: the browser falls back to A
            r.an = [dpkt.dns.DNS.RR(name=question.name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN, ttl=BLOCK_TTL,
                                    rdata=socket.inet_aton(self.block_ip))]
        return bytes(r)

    def _forward(self, data: bytes, q) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(UPSTREAM_TIMEOUT)
            try:
                s.sendto(data, self.upstream)
                reply, _ = s.recvfrom(4096)
                self.stats["forwarded"] += 1
                return reply
            except OSError:
                self.stats["upstream_errors"] += 1
                r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, opcode=q.opcode, rd=q.rd, ra=1,
                                 rcode=dpkt.dns.DNS_RCODE_SERVFAIL, qd=q.qd, an=[])
                return bytes(r)

    def _alert(self, client: str, name: str, res):
        name = name.lower().rstrip(".")
        det = dict(res or {})
        det["signals"] = [f"ShieldEdge blocked {name}, looked up by a device on your network ({client})"] + \
            list((res or {}).get("signals", []))
        det.update(input_type="URL", input=f"https://{name}/", verdict="PHISHING", kind="blocked", src=client,
                   target=name, ts=time.time(), flow_summary=f"blocked {name} for {client}",
                   confidence=max(float((res or {}).get("confidence", 0.9)), 0.9))
        try:
            self.on_block(det)
        except Exception:  # an alert problem must never break name resolution for the home
            pass

    # ------------------------------------------------------------------ server
    def serve(self, host: str = "0.0.0.0", port: int = 53):
        shield = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                reply = shield.handle(data, self.client_address[0])
                if reply:
                    sock.sendto(reply, self.client_address)

        server = socketserver.ThreadingUDPServer((host, port), Handler)
        server.daemon_threads = True
        return server


def default_upstream() -> str:
    """The resolver the device itself uses (first 'nameserver' in /etc/resolv.conf), else the usual router address."""
    try:
        for line in open("/etc/resolv.conf"):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and not parts[1].startswith("127."):
                return parts[1]
    except OSError:
        pass
    return os.environ.get("SHIELDEDGE_UPSTREAM", "192.168.1.1")
