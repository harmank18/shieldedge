"""
Soak test for a 24/7 home device: stream many synthetic hours of busy traffic (about 3 new
connections per second to always-new destinations, 30% DNS lookups of always-new names: the
worst case for detector state) through the live guardian with the scan detector, DNS watch and
beacon detector, and print memory and state sizes per hour. Memory and state should level off.

Usage: python scripts/soak_live.py [hours, default 6]     (on the Pi: try 24)
"""
import io, os, random, resource, socket, sys
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE); os.chdir(BASE)
import dpkt
from shieldedge.live import LiveGuardian
from shieldedge.network_detector import NetworkDetector
from shieldedge.url_detector import URLDetector
from shieldedge.dns_watch import DnsWatch
from shieldedge.beacon import BeaconDetector

def frame(src, dst, sp, dp, flags=0, payload=b"", udp=False):
    l4 = dpkt.udp.UDP(sport=sp, dport=dp, data=payload) if udp else dpkt.tcp.TCP(sport=sp, dport=dp, flags=flags, win=64240, data=payload)
    if udp: l4.ulen = len(l4)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=17 if udp else 6, data=l4); ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\0"*6, dst=b"\1"*6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))

def capture(hours, seed, t0=1.7e9):
    rng = random.Random(seed); buf = io.BytesIO(); w = dpkt.pcap.Writer(buf); t = t0
    S, A, F = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_FIN
    end = t + hours * 3600
    while t < end:
        t += rng.expovariate(3)  # ~3 new connections/s, many distinct destinations (worst case for state)
        c = f"192.168.1.{rng.randint(2, 60)}"; s = f"{rng.randint(1,223)}.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}"
        sp = rng.randint(30000, 60000)
        if rng.random() < 0.3:
            q = dpkt.dns.DNS(id=sp, qr=0, qd=[dpkt.dns.DNS.Q(name=f"host{rng.randint(0,10**6)}.example{rng.randint(0,999)}.com", type=1, cls=1)])
            w.writepkt(frame(c, "192.168.1.1", sp, 53, payload=bytes(q), udp=True), ts=t); continue
        for k, (a, b, p1, p2, fl) in enumerate([(c, s, sp, 443, S), (s, c, 443, sp, S | A), (c, s, sp, 443, F | A), (s, c, 443, sp, F | A)]):
            w.writepkt(frame(a, b, p1, p2, fl, b"x" * 200 if k == 2 else b""), ts=t + 0.01 * k)
    return buf.getvalue()

url = URLDetector('models/url_model.joblib')
g = LiveGuardian(NetworkDetector('models/network_model.joblib'), dns=DnsWatch(url), beacon=BeaconDetector())
for hour in range(int(sys.argv[1]) if len(sys.argv) > 1 else 6):
    g.run(io.BytesIO(capture(1, hour, 1.7e9 + hour * 3600)))   # one hour of traffic per chunk, same detectors carried over
    b = g.beacon
    print(f"hour {hour+1}: rss {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024:.0f} MB | flows {g.stats['flows']} | "
          f"meter active {len(g.meter.active)} | scan srcs {len(g.scan.events)} alerted {len(g.scan.alerted)} | "
          f"dns seen {len(g.dns.seen)} | beacon series {len(b.starts)} users {len(b.users)}", flush=True)
