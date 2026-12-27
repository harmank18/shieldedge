"""
Build a recorded "home network" capture for demos and rehearsals (no sudo, no real network):
a few minutes of normal browsing and DNS, then a device that scans another device, and one phone
looking up a phishing domain. Usage: python scripts/make_demo_capture.py OUT.pcap
"""
import os
import random
import socket
import sys

import dpkt

S, A, P, F, R = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_PUSH, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST


def frame(src, dst, sp, dp, flags=0, payload=b"", udp=False):
    l4 = dpkt.udp.UDP(sport=sp, dport=dp, data=payload) if udp else dpkt.tcp.TCP(sport=sp, dport=dp, flags=flags,
                                                                                win=64240, data=payload)
    if udp:
        l4.ulen = len(l4)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=17 if udp else 6, data=l4)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\0" * 6, dst=b"\1" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def dns_query(src, name, sp):
    q = dpkt.dns.DNS(id=sp, qr=dpkt.dns.DNS_Q, rd=1, qd=[dpkt.dns.DNS.Q(name=name, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)])
    return frame(src, "192.168.1.1", sp, 53, payload=bytes(q), udp=True)


def build(path, seed=7):
    rng, pk, t = random.Random(seed), [], 1_700_000_000.0
    phones, tv, router = ["192.168.1.21", "192.168.1.22", "192.168.1.23"], "192.168.1.40", "192.168.1.1"
    for i in range(400):  # ~3 minutes of ordinary use
        t += rng.expovariate(2.5)
        c = rng.choice(phones + [tv])
        if i % 4 == 0:
            pk.append((t, dns_query(c, rng.choice(["www.google.com", "i.ytimg.com", "web.whatsapp.com",
                                                   "www.amazon.in", "api.phonepe.com"]), 30000 + i)))
            continue
        s, sp = f"142.250.{rng.randint(0, 50)}.{rng.randint(1, 254)}", 40000 + i
        seq = [(c, s, sp, 443, S, b""), (s, c, 443, sp, S | A, b""), (c, s, sp, 443, P | A, b"x" * 300),
               (s, c, 443, sp, P | A, b"y" * 1200), (c, s, sp, 443, F | A, b""), (s, c, 443, sp, F | A, b"")]
        pk += [(t + 0.01 * k, frame(*x)) for k, x in enumerate(seq)]
    t += 5
    pk.append((t, dns_query("192.168.1.22", "sbi-kyc-help.xyz", 39999)))  # someone opens a phishing link
    t += 5
    for port in range(1, 301):  # the TV, now hacked, scans the router
        pk.append((t + port * 0.01, frame(tv, router, 51000, port, S)))
        pk.append((t + port * 0.01 + 0.001, frame(router, tv, port, 51000, R | A)))
    t += 10
    pk.append((t, dns_query("192.168.1.21", "www.google.com", 39998)))  # later traffic moves the capture clock on
    pk.sort(key=lambda x: x[0])
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for ts, fr in pk:
            w.writepkt(fr, ts=ts)
    return len(pk)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join("results", "demo_home.pcap")
    print(f"wrote {build(out)} packets to {out}")
