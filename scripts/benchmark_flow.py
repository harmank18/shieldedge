"""
Benchmark the network path: pcap -> flow meter -> kNN flow model -> scan detector -> live guardian.

Builds a synthetic capture (realistic mix: web sessions with payload, DNS over UDP, optional QUIC
video sessions, and a port scan), then times each stage separately and end to end. Synthetic traffic keeps the numbers
reproducible and private; it is not a substitute for a real capture.

Usage : python scripts/benchmark_flow.py [--sessions 2000] [--repeats 3]
Output: results/flow_benchmark_<device>.json and .md
Run the same command on the Raspberry Pi 5 to compare.
"""

import argparse
import io
import json
import os
import random
import socket
import statistics
import sys
import time

import dpkt

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from shieldedge.device import device_info, device_slug  # noqa: E402
from shieldedge.flow_meter import FlowMeter, _ip_from_frame, flows_to_frame  # noqa: E402
from shieldedge.live import LiveGuardian  # noqa: E402
from shieldedge.network_detector import NetworkDetector, cic_to_features  # noqa: E402
from shieldedge.scan_detector import scan_alerts  # noqa: E402

S, A, P, F, R = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_PUSH, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST


def frame(src, dst, sport, dport, flags=0, payload=b"", udp=False):
    if udp:
        l4 = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
        l4.ulen = len(l4)
        proto = dpkt.ip.IP_PROTO_UDP
    else:
        l4 = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, win=64240, data=payload)
        proto = dpkt.ip.IP_PROTO_TCP
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x01" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def synthetic_capture(sessions: int, seed: int = 0, scan: bool = True, quic: int = 0) -> bytes:
    rng = random.Random(seed)
    pkts, t = [], 1_700_000_000.0
    for i in range(sessions):
        t += rng.expovariate(20)  # ~20 new connections per second
        client, server = f"192.168.1.{rng.randint(2, 40)}", f"142.250.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        sport = 32768 + (i % 28000)
        if i % 5 == 0:  # DNS query + answer
            pkts += [(t, frame(client, "192.168.1.1", sport, 53, payload=b"q" * 40, udp=True)),
                     (t + 0.01, frame("192.168.1.1", client, 53, sport, payload=b"a" * 120, udp=True))]
            continue
        seq = [(client, server, sport, 443, S, b""), (server, client, 443, sport, S | A, b""),
               (client, server, sport, 443, A, b"")]
        for _ in range(rng.randint(2, 12)):
            seq.append((client, server, sport, 443, P | A, b"x" * rng.randint(100, 600)))
            seq.append((server, client, 443, sport, P | A, b"y" * rng.randint(500, 1400)))
        seq += [(client, server, sport, 443, F | A, b""), (server, client, 443, sport, F | A, b"")]
        for k, (s, d, sp, dp, fl, pl) in enumerate(seq):
            pkts.append((t + 0.005 * k, frame(s, d, sp, dp, fl, pl)))
    for i in range(quic):  # QUIC (UDP 443) video sessions: little upstream, bursts of full-size packets down
        t += rng.expovariate(5)
        client, server, sport = f"192.168.1.{rng.randint(2, 40)}", f"172.217.{rng.randint(0, 255)}.{rng.randint(1, 254)}", 20000 + i
        k = 0
        for _ in range(rng.randint(20, 80)):
            pkts.append((t + 0.01 * k, frame(client, server, sport, 443, payload=b"q" * rng.randint(30, 120), udp=True)))
            k += 1
            for _ in range(rng.randint(2, 6)):
                pkts.append((t + 0.01 * k, frame(server, client, 443, sport, payload=b"v" * 1250, udp=True)))
                k += 1
    t += 1
    for port in range(1, 1001 if scan else 1):  # one port scan
        pkts.append((t + port * 0.001, frame("192.168.1.66", "192.168.1.1", 40000, port, S)))
        pkts.append((t + port * 0.001 + 0.0002, frame("192.168.1.1", "192.168.1.66", port, 40000, R | A)))
    pkts.sort(key=lambda p: p[0])
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for ts, fr in pkts:
        w.writepkt(fr, ts=ts)
    return buf.getvalue()


def best_of(fn, repeats):
    times = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        out = fn()
        times.append(time.perf_counter() - t0)
    return min(times), statistics.median(times), out


def main():
    ap = argparse.ArgumentParser(description="ShieldEdge network-path benchmark")
    ap.add_argument("--sessions", type=int, default=2000)
    ap.add_argument("--repeats", type=int, default=3)
    a = ap.parse_args()

    data = synthetic_capture(a.sessions)
    det = NetworkDetector(os.path.join(BASE_DIR, "models", "network_model.joblib"))

    def meter_only():
        m, n = FlowMeter(), 0
        reader = dpkt.pcap.Reader(io.BytesIO(data))
        for ts, buf in reader:
            n += 1
            ip = _ip_from_frame(buf, reader.datalink())
            if ip is not None:
                m.add_packet(float(ts), ip)
        return n, flows_to_frame(m.flush())

    t_meter, med_meter, (n_pkts, flows) = best_of(meter_only, a.repeats)
    feats = cic_to_features(flows)
    t_knn, med_knn, _ = best_of(lambda: det.predict_frame(feats, "bench"), a.repeats)
    t_scan, med_scan, alerts = best_of(lambda: scan_alerts(flows), a.repeats)
    t_live, med_live, stats = best_of(lambda: LiveGuardian(det).run(io.BytesIO(data)), a.repeats)

    n_flows = len(flows)
    res = {
        "device": device_info(), "sessions": a.sessions, "packets": n_pkts, "flows": n_flows,
        "capture_mb": round(len(data) / 1e6, 2), "scan_alerts": len(alerts), "repeats": a.repeats,
        "flow_meter_pkts_per_s": round(n_pkts / t_meter), "knn_flows_per_s": round(n_flows / t_knn),
        "scan_detector_flows_per_s": round(n_flows / t_scan),
        "live_end_to_end_pkts_per_s": round(n_pkts / t_live), "live_end_to_end_flows_per_s": round(n_flows / t_live),
        "seconds_best": {"flow_meter": round(t_meter, 3), "knn": round(t_knn, 3), "scan": round(t_scan, 3),
                         "live": round(t_live, 3)},
        "seconds_median": {"flow_meter": round(med_meter, 3), "knn": round(med_knn, 3), "scan": round(med_scan, 3),
                           "live": round(med_live, 3)},
        "live_stats": stats,
    }
    os.makedirs(os.path.join(BASE_DIR, "results"), exist_ok=True)
    stem = os.path.join(BASE_DIR, "results", f"flow_benchmark_{device_slug()}")
    json.dump(res, open(stem + ".json", "w"), indent=1)
    md = [f"# Network path benchmark: {device_slug()}", "",
          f"Synthetic capture: {n_pkts:,} packets, {n_flows:,} flows ({res['capture_mb']} MB), "
          f"best of {a.repeats} runs.", "",
          "| Stage | Throughput |", "|---|---|",
          f"| Flow meter (pcap parse + flow building) | {res['flow_meter_pkts_per_s']:,} packets/s |",
          f"| kNN flow model | {res['knn_flows_per_s']:,} flows/s |",
          f"| Scan detector | {res['scan_detector_flows_per_s']:,} flows/s |",
          f"| Live guardian end to end | {res['live_end_to_end_pkts_per_s']:,} packets/s "
          f"({res['live_end_to_end_flows_per_s']:,} flows/s) |", "",
          f"Scan alerts raised: {len(alerts)} (one port scan is planted)."]
    open(stem + ".md", "w").write("\n".join(md) + "\n")
    print("\n".join(md), f"\n\nwrote {stem}.json / .md")


if __name__ == "__main__":
    main()
