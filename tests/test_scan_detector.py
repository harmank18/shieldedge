"""Per-host scan / sweep detection across flows."""

import pandas as pd

from shieldedge import i18n
from shieldedge.scan_detector import ScanDetector, scan_alerts
from test_flow_meter import A, P, R, S, _frame, _write

T0 = 1_700_000_000.0


def flow(src, dst, dport, ts, proto=6, syn=1, bwd=1, rst=1, bwd_bytes=0):
    return {"Src IP": src, "Dst IP": dst, "Dst Port": dport, "Timestamp": ts, "Protocol": proto,
            "SYN Flag Count": syn, "Total Bwd packets": bwd, "RST Flag Count": rst,
            "Total Length of Bwd Packet": bwd_bytes}


def test_port_scan_alerts_once():
    rows = [flow("10.0.0.66", "10.0.0.1", 1000 + i, T0 + i * 0.1) for i in range(200)]
    alerts = scan_alerts(pd.DataFrame(rows))
    assert len(alerts) == 1
    a = alerts[0]
    assert a["kind"] == "port_scan" and a["verdict"] == "ANOMALY" and a["src"] == "10.0.0.66"
    assert a["count"] == 15 and 0.6 <= a["confidence"] <= 0.99
    assert "refused or unanswered" in a["signals"][1]


def test_sweep_needs_failed_attempts():
    failed = [flow("10.0.0.66", f"10.0.1.{i}", 22, T0 + i, bwd=0, rst=0) for i in range(30)]
    alerts = scan_alerts(pd.DataFrame(failed))
    assert [a["kind"] for a in alerts] == ["host_sweep"] and "port 22" in alerts[0]["signals"][0]
    # a browser: 60 different servers on 443 in a minute, all answered -> nothing
    browsing = [flow("192.168.1.5", f"142.250.0.{i}", 443, T0 + i, rst=0, bwd=12, bwd_bytes=9000) for i in range(60)]
    assert scan_alerts(pd.DataFrame(browsing)) == []


def test_window_and_false_alarm_controls():
    slow = [flow("10.0.0.66", "10.0.0.1", 1000 + i, T0 + i * 10) for i in range(40)]  # 1 port per 10 s
    assert scan_alerts(pd.DataFrame(slow)) == []
    midstream = [flow("142.250.0.1", "192.168.1.5", 50000 + i, T0 + i * 0.1, syn=0, rst=0) for i in range(50)]
    assert scan_alerts(pd.DataFrame(midstream)) == []  # no SYN seen: direction unknown
    udp_replies = [flow("8.8.8.8", "192.168.1.5", 50000 + i, T0 + i * 0.1, proto=17, syn=0) for i in range(50)]
    assert scan_alerts(pd.DataFrame(udp_replies)) == []


def test_streaming_matches_batch():
    det = ScanDetector()
    rows = [flow("10.0.0.66", "10.0.0.1", 1000 + i, T0 + i * 0.1) for i in range(50)]
    streamed = [a for r in rows for a in det.add_flow(r)]
    assert len(streamed) == 1 and streamed[0]["count"] == 15


def test_signals_translated():
    a = scan_alerts(pd.DataFrame([flow("10.0.0.66", "10.0.0.1", 1000 + i, T0 + i * 0.1) for i in range(60)]))[0]
    for lang in ("hi", "hinglish"):
        assert all(i18n.translate_signal(s, lang) != s for s in a["signals"])


def test_pcap_scan_end_to_end(tmp_path):
    from shieldedge.network_detector import NetworkDetector
    pkts = []
    for i in range(100):  # SYN to 100 ports on the target, each answered by RST
        t = T0 + i * 0.01
        pkts.append((t, _frame("10.0.0.66", "10.0.0.1", 40000, 1 + i, S)))
        pkts.append((t + 0.001, _frame("10.0.0.1", "10.0.0.66", 1 + i, 40000, R | A)))
    for i in range(5):  # some normal sessions
        t = T0 + 5 + i
        pkts += [(t, _frame("10.0.0.5", "93.184.216.34", 50000 + i, 443, S)),
                 (t + 0.01, _frame("93.184.216.34", "10.0.0.5", 443, 50000 + i, S | A)),
                 (t + 0.02, _frame("10.0.0.5", "93.184.216.34", 50000 + i, 443, P | A, b"x" * 200)),
                 (t + 0.03, _frame("93.184.216.34", "10.0.0.5", 443, 50000 + i, P | A, b"y" * 900))]
    path = tmp_path / "scan.pcap"
    _write(str(path), pkts)
    results, alerts = NetworkDetector("models/network_model.joblib").analyse_pcap(str(path))
    assert len(results) == 105
    assert len(alerts) == 1 and alerts[0]["kind"] == "port_scan" and alerts[0]["target"] == "10.0.0.1"
