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

import ipaddress
import os
import socket
import socketserver
import struct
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
        self.allow = {a.lower().rstrip(".") for a in allow}  # sites the family unblocked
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
        if "." not in name or allowed(name, self.allow) or name.endswith((".local", ".lan", ".home", ".arpa")):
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
            self.verdicts = {k: v for k, v in self.verdicts.items() if not allowed(k, {name})}

    # ------------------------------------------------------------------ DNS handling
    def handle(self, data: bytes, client: str, tcp: bool = False) -> bytes:
        if not _is_home(client):  # never answer the internet (open resolvers are abused for attacks)
            return b""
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
        return self._forward(data, q, tcp)

    def _blocked_answer(self, q) -> bytes:
        r = dpkt.dns.DNS(id=q.id, qr=dpkt.dns.DNS_R, opcode=q.opcode, rd=q.rd, ra=1, rcode=dpkt.dns.DNS_RCODE_NOERR,
                         qd=q.qd, an=[])
        question = q.qd[0]
        if question.type == dpkt.dns.DNS_A:  # AAAA/HTTPS get an empty answer: the browser falls back to A
            r.an = [dpkt.dns.DNS.RR(name=question.name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN, ttl=BLOCK_TTL,
                                    rdata=socket.inet_aton(self.block_ip))]
        return bytes(r)

    def _forward(self, data: bytes, q, tcp: bool = False) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
            s.settimeout(UPSTREAM_TIMEOUT)
            try:
                s.connect(self.upstream)  # connected: replies from any other address are dropped
                if tcp:
                    s.sendall(struct.pack("!H", len(data)) + data)
                    reply = _read_tcp(s)
                else:
                    s.send(data)
                    reply = s.recv(65535)
                if reply[:2] != data[:2]:
                    raise OSError("reply to another question")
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

        class TcpHandler(socketserver.BaseRequestHandler):  # long answers: phones ask again over TCP
            def handle(self):
                self.request.settimeout(UPSTREAM_TIMEOUT)
                try:
                    reply = shield.handle(_read_tcp(self.request), self.client_address[0], tcp=True)
                    if reply:
                        self.request.sendall(struct.pack("!H", len(reply)) + reply)
                except OSError:
                    pass

        class TcpServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = daemon_threads = True

        server = socketserver.ThreadingUDPServer((host, port), Handler)
        server.daemon_threads = True
        try:
            tcp = TcpServer(server.server_address, TcpHandler)
        except OSError:
            server.server_close()
            raise
        threading.Thread(target=tcp.serve_forever, daemon=True).start()
        return server


def allowed(name: str, sites) -> bool:
    """Whether the family unblocked this name, or the site it belongs to."""
    return any(name == s or name.endswith("." + s) for s in sites)


def _is_home(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _read_tcp(sock) -> bytes:
    """One length-prefixed DNS message."""
    data, want = b"", 2
    while len(data) < want:
        chunk = sock.recv(65537)
        if not chunk:
            raise OSError("connection closed")
        data += chunk
        if len(data) >= 2:
            want = 2 + struct.unpack("!H", data[:2])[0]
    return data[2:want]


def default_upstream(resolv: str = "/etc/resolv.conf", routes: str = "/proc/net/route", own: str = None) -> str:
    """The resolver this device itself uses, else the router. Never this device: once the router hands it out as the
    home's DNS server, it may see its own address there, and lookups would go round in circles."""
    chosen = os.environ.get("SHIELDEDGE_UPSTREAM")
    if chosen:
        return chosen
    own = own or lan_address()
    try:
        for line in open(resolv):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1] \
                    and not parts[1].startswith("127.") and parts[1] != own:
                return parts[1]
    except OSError:
        pass
    try:
        for line in open(routes).readlines()[1:]:
            f = line.split()
            if f[1] == "00000000" and int(f[3], 16) & 2:  # the default route, through a gateway
                return socket.inet_ntoa(struct.pack("<I", int(f[2], 16)))
    except (OSError, IndexError, ValueError):
        pass
    return "192.168.1.1"


def lan_address() -> str:
    """This device's address on the home network (no packet is sent)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.168.1.1", 9))
            return s.getsockname()[0]
        except OSError:
            return "0.0.0.0"
