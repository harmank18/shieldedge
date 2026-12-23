"""Learning the user's own normal traffic (network baseline)."""

import importlib.util
import os
import subprocess
import sys

import pytest

from shieldedge.baseline import MIN_FLOWS, learn_baseline, load_baseline, save_baseline
from shieldedge.flow_meter import pcap_to_flows
from shieldedge.network_detector import NetworkDetector, cic_to_features
from shieldedge.scan_detector import scan_alerts

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL = os.path.join(BASE, "models", "network_model.joblib")


def _bench():
    spec = importlib.util.spec_from_file_location("benchmark_flow", os.path.join(BASE, "scripts", "benchmark_flow.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _capture(tmp_path, name, sessions, seed, scan, quic=0):
    p = tmp_path / f"{name}.pcap"
    p.write_bytes(_bench().synthetic_capture(sessions, seed, scan, quic))
    return p


SCANNER = "192.168.1.66"


def _flagged(det, flows, scanner: bool):
    """Flagged share among the scanner's flows (scanner=True) or among all other, normal flows."""
    res = det.predict_frame(cic_to_features(flows), "t")
    pick = [r for r, src in zip(res, flows["Src IP"]) if (src == SCANNER) == scanner]
    return sum(r["verdict"] != "SAFE" for r in pick) / len(pick)


def test_baseline_cuts_false_alarms_keeps_scan_sensitivity(tmp_path):
    det = NetworkDetector(MODEL)
    # QUIC video (UDP 443) is common at home but rare in the 2017 training data, so it is flagged
    learn = pcap_to_flows(str(_capture(tmp_path, "normal", 300, 1, False, quic=150)))
    test = pcap_to_flows(str(_capture(tmp_path, "test", 200, 2, True, quic=100)))
    bundle = learn_baseline(det, learn, source="normal.pcap")
    info = bundle["meta"]["baseline"]
    assert info["flagged_after"] < info["flagged_before"]
    normal_before, scan_before = _flagged(det, test, False), _flagged(det, test, True)
    path = save_baseline(bundle, str(tmp_path / "local" / "b.joblib"))
    det2 = NetworkDetector(MODEL)
    assert load_baseline(det2, path)["local_flows"] == info["local_flows"]
    normal_after, scan_after = _flagged(det2, test, False), _flagged(det2, test, True)
    assert normal_before > 0.2 and normal_after < normal_before / 2
    assert scan_after >= scan_before - 0.02          # scan probes still stand out as before
    assert len(scan_alerts(test)) == 1               # the scan detector does not use the baseline at all
    assert det.bundle is not bundle                  # learning never changes the loaded model in place


def test_baseline_needs_enough_flows(tmp_path):
    flows = pcap_to_flows(str(_capture(tmp_path, "tiny", 20, 1, False)))
    assert len(flows) < MIN_FLOWS
    with pytest.raises(ValueError):
        learn_baseline(NetworkDetector(MODEL), flows)


def test_missing_baseline_is_ignored(tmp_path):
    det = NetworkDetector(MODEL)
    original = det.bundle
    assert load_baseline(det, str(tmp_path / "nothing.joblib")) == {}
    assert det.bundle is original


def test_cli_learn_and_use_baseline(tmp_path):
    cap = _capture(tmp_path, "normal", 300, 1, False, quic=100)
    env = dict(os.environ, SHIELDEDGE_BASELINE=str(tmp_path / "local" / "b.joblib"), SHIELDEDGE_DB=str(tmp_path / "a.db"))
    run = lambda *a: subprocess.run([sys.executable, os.path.join(BASE, "shieldedge.py"), *a], capture_output=True,
                                    cwd=BASE, env=env, timeout=300)
    out = run("--learn-baseline", str(cap))
    assert out.returncode == 0, out.stderr.decode()
    assert "flagged share went from" in out.stdout.decode() and (tmp_path / "local" / "b.joblib").exists()
    out = run("--pcap", str(_capture(tmp_path, "t", 50, 3, False)), "--fast")
    assert "Using your network baseline" in out.stdout.decode()
    out = run("--pcap", str(_capture(tmp_path, "t2", 50, 3, False)), "--fast", "--no-baseline")
    assert "Using your network baseline" not in out.stdout.decode()


def test_scanner_traffic_is_never_learned(tmp_path):
    flows = pcap_to_flows(str(_capture(tmp_path, "withscan", 300, 4, True)))
    bundle = learn_baseline(NetworkDetector(MODEL), flows)
    info = bundle["meta"]["baseline"]
    assert info["excluded_scanners"] == [SCANNER]
    assert info["local_flows"] + info["holdout_flows"] == int((flows["Src IP"] != SCANNER).sum())


def test_cli_missing_capture(tmp_path):
    out = subprocess.run([sys.executable, os.path.join(BASE, "shieldedge.py"), "--learn-baseline", str(tmp_path / "x.pcap")],
                         capture_output=True, cwd=BASE, timeout=120)
    assert out.returncode != 0 and b"Capture not found" in out.stderr and b"Traceback" not in out.stderr


def test_baseline_remembers_series_for_beacon_alerts(tmp_path):
    flows = pcap_to_flows(str(_capture(tmp_path, "n", 300, 1, False, quic=20)))
    bundle = learn_baseline(NetworkDetector(MODEL), flows)
    assert len(bundle["known_series"]) > 100 and all(s.count("|") == 2 for s in bundle["known_series"])
    path = save_baseline(bundle, str(tmp_path / "b.joblib"))
    info = load_baseline(NetworkDetector(MODEL), path)
    assert info["known_series"] == bundle["known_series"]
