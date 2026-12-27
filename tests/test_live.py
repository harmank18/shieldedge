"""Live guardian: a pcap streamed through stdin behaves like a live interface."""

import io
import os
import subprocess
import sys

from shieldedge import live
from shieldedge.live import LiveGuardian
from shieldedge.network_detector import NetworkDetector
from test_flow_meter import A, P, R, S, _frame, _write

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T0 = 1_700_000_000.0


def _capture(path):
    pkts = []
    for i in range(5):  # normal sessions before the scan
        t = T0 + i
        pkts += [(t, _frame("10.0.0.5", "93.184.216.34", 50000 + i, 443, S)),
                 (t + 0.01, _frame("93.184.216.34", "10.0.0.5", 443, 50000 + i, S | A)),
                 (t + 0.02, _frame("10.0.0.5", "93.184.216.34", 50000 + i, 443, P | A, b"x" * 200)),
                 (t + 0.03, _frame("93.184.216.34", "10.0.0.5", 443, 50000 + i, P | A, b"y" * 900))]
    for i in range(60):  # then a port scan
        t = T0 + 10 + i * 0.01
        pkts.append((t, _frame("10.0.0.66", "10.0.0.1", 40000, 1 + i, S)))
        pkts.append((t + 0.001, _frame("10.0.0.1", "10.0.0.66", 1 + i, 40000, R | A)))
    pkts.append((T0 + 30, _frame("10.0.0.5", "93.184.216.34", 50100, 443, S)))  # later packet: closes the window
    _write(str(path), pkts)


def test_live_guardian_stream(tmp_path):
    path = tmp_path / "cap.pcap"
    _capture(path)
    flows, alerts = [], []
    det = NetworkDetector(os.path.join(BASE, "models", "network_model.joblib"))
    stats = LiveGuardian(det, flows.append, alerts.append).run(io.BytesIO(path.read_bytes()))
    assert stats["packets"] == 5 * 4 + 60 * 2 + 1
    assert stats["flows"] == 66 and len(flows) == 66
    assert [a["kind"] for a in alerts] == ["port_scan"]
    # scan flows were reported before the end of the stream (closed by RST, not by the final flush)
    assert flows.index(next(f for f in flows if "10.0.0.66" in f["endpoints"])) < 65


def test_truncated_stream_is_handled(tmp_path):
    path = tmp_path / "cap.pcap"
    _capture(path)
    data = path.read_bytes()[:-7]  # capture stopped mid-packet
    stats = LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib"))).run(io.BytesIO(data))
    assert stats["packets"] in (140, 141) and stats["flows"] >= 65  # no crash; the cut packet may be kept


def test_cli_live_stdin(tmp_path):
    path = tmp_path / "cap.pcap"
    _capture(path)
    env = dict(os.environ, SHIELDEDGE_DB=str(tmp_path / "alerts.db"), SHIELDEDGE_BASELINE=str(tmp_path / "none.joblib"))
    out = subprocess.run([sys.executable, os.path.join(BASE, "shieldedge.py"), "--live", "-", "--lang", "hinglish"],
                         input=path.read_bytes(), capture_output=True, cwd=BASE, env=env, timeout=300)
    text = out.stdout.decode()
    assert out.returncode == 0, out.stderr.decode()
    assert "SCAN ALERT" in text and "port scan" in text.lower() and "141 packets, 66 flows" in text


def test_interface_failure_hint(monkeypatch):
    class FakeProc:
        stdout = io.BytesIO(b"")
        stderr = io.BytesIO(b"tcpdump: wlan9: You don't have permission to capture on that device")
    monkeypatch.setattr(live.shutil, "which", lambda name: "/usr/bin/tcpdump")
    monkeypatch.setattr(live.subprocess, "Popen", lambda *a, **k: FakeProc())
    stream, proc = live.open_source("wlan9")
    assert stream.read() == b""
    hint = live.capture_error_hint(proc)
    assert "permission" in hint and "setcap" in hint


def test_benchmark_capture_smoke():
    import importlib.util
    spec = importlib.util.spec_from_file_location("benchmark_flow", os.path.join(BASE, "scripts", "benchmark_flow.py"))
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    data = bench.synthetic_capture(50)
    alerts = []
    stats = LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib")),
                         on_alert=alerts.append).run(io.BytesIO(data))
    assert stats["flows"] > 1000 and [a["kind"] for a in alerts] == ["port_scan"]


def test_unanswered_scan_alerts_quickly(tmp_path):
    """SYNs to filtered ports get no reply; the alert must not wait for the 60 s idle timeout."""
    pkts = [(T0 + i * 0.05, _frame("10.0.0.66", "10.0.0.1", 40000, 100 + i, S)) for i in range(30)]
    # unrelated traffic keeps the capture clock moving; stop 15 s after the scan
    pkts += [(T0 + 2 + k, _frame("10.0.0.5", "8.8.8.8", 53000 + k, 53, udp=True, payload=b"q" * 30)) for k in range(14)]
    path = tmp_path / "filtered.pcap"
    _write(str(path), pkts)
    seen = []
    g = LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib")), on_alert=seen.append)
    orig = g.meter.flush
    g.meter.flush = lambda: (seen.append("flush"), orig())[1]
    g.run(io.BytesIO(path.read_bytes()))
    assert seen[0] != "flush" and seen[0]["kind"] == "port_scan"  # raised during the stream, before the final flush


def test_scan_detector_forgets_old_sources():
    from shieldedge.scan_detector import ScanDetector
    det = ScanDetector()
    for i in range(5000):
        det.add_flow({"Src IP": f"10.1.{i // 250}.{i % 250}", "Dst IP": "10.0.0.1", "Dst Port": 80, "Timestamp": T0 + i,
                      "Protocol": 6, "SYN Flag Count": 1, "Total Bwd packets": 1, "RST Flag Count": 0,
                      "Total Length of Bwd Packet": 100})
    assert len(det.events) <= 61


def test_demo_capture_produces_both_home_alerts(tmp_path):
    import importlib.util
    from shieldedge.dns_watch import DnsWatch
    from shieldedge.url_detector import URLDetector
    spec = importlib.util.spec_from_file_location("mdc", os.path.join(BASE, "scripts", "make_demo_capture.py"))
    mdc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mdc)
    path = tmp_path / "demo.pcap"
    mdc.build(str(path))
    alerts = []
    LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib")), on_alert=alerts.append,
                 dns=DnsWatch(URLDetector(os.path.join(BASE, "models", "url_model.joblib")))).run(io.BytesIO(path.read_bytes()))
    kinds = sorted({a["kind"] for a in alerts})
    assert kinds == ["dns", "port_scan"]
    assert any(a.get("target") == "sbi-kyc-help.xyz" for a in alerts)
