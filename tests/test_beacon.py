"""Beacon alerts: new clockwork-regular connections from a single device."""

import io
import os
import random

from shieldedge import i18n
from shieldedge.beacon import BeaconDetector, series_key
from shieldedge.live import LiveGuardian
from shieldedge.network_detector import NetworkDetector
from test_flow_meter import A, F, P, S, _frame, _write

T0 = 1_700_000_000.0
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rows(src, dst, port, period, n, jitter=0.0, start=0.0, seed=0):
    rng = random.Random(seed)
    t, out = T0 + start, []
    for _ in range(n):
        out.append({"Src IP": src, "Dst IP": dst, "Dst Port": port, "Timestamp": t})
        t += period * (1 + rng.uniform(-jitter, jitter))
    return out


def feed(det, flows):
    return [a for r in sorted(flows, key=lambda r: r["Timestamp"]) for a in det.add_flow(r)]


def test_new_regular_series_alerts_once():
    cam = rows("192.168.1.50", "45.61.136.77", 8443, 60, 30, jitter=0.05)
    alerts = feed(BeaconDetector(), cam)
    assert len(alerts) == 1 and alerts[0]["kind"] == "beacon" and alerts[0]["verdict"] == "ANOMALY"
    assert "every 60 s like clockwork" in alerts[0]["signals"][0]


def test_known_shared_irregular_and_wellknown_series_are_quiet():
    tv = rows("192.168.1.40", "52.10.20.30", 443, 300, 20)
    known = [series_key(tv[0])]
    push = rows("192.168.1.21", "142.250.4.188", 5228, 240, 20) + rows("192.168.1.22", "142.250.4.188", 5228, 540, 20)
    ntp = rows("192.168.1.40", "162.159.200.1", 123, 1024, 20)
    browsing = rows("192.168.1.30", "142.250.9.9", 443, 30, 40, jitter=0.9, seed=3)
    assert feed(BeaconDetector(known), tv + push + ntp + browsing) == []


def test_signals_translated():
    a = feed(BeaconDetector(), rows("192.168.1.50", "45.61.136.77", 8443, 60, 12))[0]
    for lang in ("hi", "hinglish"):
        assert all(i18n.translate_signal(s, lang) != s for s in a["signals"])


def test_live_capture_with_beaconing_camera(tmp_path):
    pkts = []
    for i in range(12):  # a short TLS-like session to the controller every 60 s
        t, sp = T0 + 60 * i, 40000 + i
        pkts += [(t, _frame("192.168.1.50", "45.61.136.77", sp, 8443, S)),
                 (t + 0.02, _frame("45.61.136.77", "192.168.1.50", 8443, sp, S | A)),
                 (t + 0.04, _frame("192.168.1.50", "45.61.136.77", sp, 8443, P | A, b"x" * 300)),
                 (t + 0.06, _frame("45.61.136.77", "192.168.1.50", 8443, sp, P | A, b"y" * 120)),
                 (t + 0.08, _frame("192.168.1.50", "45.61.136.77", sp, 8443, F | A)),
                 (t + 0.10, _frame("45.61.136.77", "192.168.1.50", 8443, sp, F | A))]
    path = tmp_path / "cam.pcap"
    _write(str(path), pkts)
    alerts = []
    LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib")), on_alert=alerts.append,
                 beacon=BeaconDetector()).run(io.BytesIO(path.read_bytes()))
    assert [a["kind"] for a in alerts] == ["beacon"]
    quiet = []
    LiveGuardian(NetworkDetector(os.path.join(BASE, "models", "network_model.joblib")), on_alert=quiet.append,
                 beacon=BeaconDetector(["192.168.1.50|45.61.136.77|8443"])).run(io.BytesIO(path.read_bytes()))
    assert quiet == []  # the same series in the baseline is normal for this home


def test_state_is_pruned_for_24_7_use():
    det = BeaconDetector()
    for i in range(20_000):  # 20k one-off destinations over ~5.5 hours
        det.add_flow({"Src IP": "192.168.1.5", "Dst IP": f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}",
                      "Dst Port": 443, "Timestamp": T0 + i})
    assert len(det.starts) < 9000 and len(det.users) < 9000   # only the last ~2 hours are kept
