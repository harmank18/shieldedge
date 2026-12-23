"""Flow meter: synthetic pcaps with known flows -> CICFlowMeter-style features."""
import os
import socket
import sys

import dpkt
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shieldedge"))
from flow_meter import pcap_to_flows  # noqa: E402

CLIENT, SERVER = "192.168.1.10", "192.168.1.20"


def _frame(src, dst, sport, dport, flags=0, payload=b"", udp=False, win=64240):
    if udp:
        l4 = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
        l4.ulen = len(l4)
        proto = dpkt.ip.IP_PROTO_UDP
    else:
        l4 = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, win=win, data=payload)
        proto = dpkt.ip.IP_PROTO_TCP
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x01" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def _write(path, packets):
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh)
        for ts, frame in packets:
            w.writepkt(frame, ts=ts)


S, A, P, F, R = dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_PUSH, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST


def test_tcp_session_features(tmp_path):
    pkts = [
        (0.000, _frame(CLIENT, SERVER, 50000, 80, S, win=29200)),
        (0.010, _frame(SERVER, CLIENT, 80, 50000, S | A)),
        (0.020, _frame(CLIENT, SERVER, 50000, 80, A)),
        (0.030, _frame(CLIENT, SERVER, 50000, 80, P | A, b"x" * 100)),
        (0.040, _frame(SERVER, CLIENT, 80, 50000, P | A, b"y" * 300)),
        (0.050, _frame(CLIENT, SERVER, 50000, 80, F | A)),
    ]
    path = tmp_path / "session.pcap"
    _write(path, pkts)
    df = pcap_to_flows(str(path))
    assert len(df) == 1
    row = df.iloc[0]
    assert (row["Src IP"], row["Dst Port"], row["Protocol"]) == (CLIENT, 80, 6)
    assert row["Total Fwd Packet"] == 4 and row["Total Bwd packets"] == 2
    assert row["Total Length of Fwd Packet"] == 100 and row["Total Length of Bwd Packet"] == 300
    assert row["Flow Duration"] == pytest.approx(50_000, rel=1e-6)      # microseconds
    assert row["Flow Packets/s"] == pytest.approx(6 / 0.05)
    assert row["Flow Bytes/s"] == pytest.approx(400 / 0.05)
    assert row["Flow IAT Mean"] == pytest.approx(10_000, rel=1e-6)
    assert row["SYN Flag Count"] == 2 and row["FIN Flag Count"] == 1 and row["PSH Flag Count"] == 2
    assert row["FWD Init Win Bytes"] == 29200


def test_udp_and_scan_flows(tmp_path):
    pkts = [(0.0, _frame(CLIENT, "8.8.8.8", 40000, 53, payload=b"q" * 40, udp=True)),
            (0.02, _frame("8.8.8.8", CLIENT, 53, 40000, payload=b"a" * 120, udp=True))]
    t = 1.0
    for port in range(1, 101):                       # SYN scan, closed ports answer RST
        pkts.append((t, _frame(CLIENT, SERVER, 45000, port, S)))
        pkts.append((t + 0.0005, _frame(SERVER, CLIENT, port, 45000, R | A, win=0)))
        t += 0.001
    path = tmp_path / "scan.pcap"
    _write(path, pkts)
    df = pcap_to_flows(str(path))
    assert len(df) == 101
    dns = df[df["Protocol"] == 17].iloc[0]
    assert dns["Dst Port"] == 53 and dns["Total Fwd Packet"] == 1 and dns["Total Bwd packets"] == 1
    assert dns["FWD Init Win Bytes"] == -1
    scan = df[df["Protocol"] == 6]
    assert (scan["Total Fwd Packet"] == 1).all() and (scan["RST Flag Count"] == 1).all()


def test_detector_scores_pcap(tmp_path):
    from network_detector import NetworkDetector
    pkts = []
    t = 0.0
    for port in range(1, 51):
        pkts.append((t, _frame(CLIENT, SERVER, 45000, port, S)))
        pkts.append((t + 0.0005, _frame(SERVER, CLIENT, port, 45000, R | A, win=0)))
        t += 0.001
    path = tmp_path / "scan.pcap"
    _write(path, pkts)
    results = NetworkDetector().predict_pcap(str(path))
    assert len(results) == 50
    assert all("endpoints" in r for r in results)
    assert sum(r["verdict"] != "SAFE" for r in results) >= 45   # reset-on-connect scan flows are flagged


def test_empty_capture(tmp_path):
    path = tmp_path / "empty.pcap"
    _write(path, [])
    assert pcap_to_flows(str(path)).empty


def test_tcp_close_stays_in_one_flow(tmp_path):
    """The peer's FIN and the last ACK belong to the session, not to a new 2-packet flow."""
    c, s = "10.0.0.5", "93.184.216.34"
    t = 1_700_000_000.0
    pkts = [(t, _frame(c, s, 50000, 443, S)), (t + 0.01, _frame(s, c, 443, 50000, S | A)),
            (t + 0.02, _frame(c, s, 50000, 443, P | A, b"x" * 200)), (t + 0.03, _frame(s, c, 443, 50000, P | A, b"y" * 900)),
            (t + 0.04, _frame(c, s, 50000, 443, F | A)), (t + 0.05, _frame(s, c, 443, 50000, F | A)),
            (t + 0.06, _frame(c, s, 50000, 443, A)),
            # port reused right away by a new connection: must start a new flow
            (t + 0.30, _frame(c, s, 50000, 443, S)), (t + 0.31, _frame(s, c, 443, 50000, R | A))]
    path = tmp_path / "close.pcap"
    _write(str(path), pkts)
    flows = pcap_to_flows(str(path))
    assert len(flows) == 2
    first = flows.iloc[0]
    assert first["Total Fwd Packet"] == 4 and first["Total Bwd packets"] == 3 and first["FIN Flag Count"] == 2
    assert flows.iloc[1]["RST Flag Count"] == 1
