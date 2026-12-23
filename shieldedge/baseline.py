"""
"Learn my network": adapt the flow model to the user's own normal traffic.

The kNN novelty model judges a flow by its distance to 20,000 benign CIC-IDS-2017 (2017 testbed)
reference flows. Modern home traffic (QUIC, CDNs, short HTTPS bursts) can sit far from that set
and get flagged. A baseline adds flows from a capture of the user's *normal* traffic to the
reference set, in the model's own feature space. Preprocessing and thresholds stay exactly as
trained, so traffic that resembles neither the testbed nor this network still scores high, and
the per-device scan detector is not affected at all.

Caveats (shown to the user): record the baseline when nothing suspicious is happening - anything
in it is treated as normal afterwards. It is stored only on this device (models/local/, git-ignored).

Usage: python shieldedge.py --learn-baseline normal.pcap   (record with: sudo timeout 600 tcpdump -i wlan0 -w normal.pcap)
"""

import copy
import os
import time

import joblib
import numpy as np

from shieldedge.network_detector import FLOW_FEATURE_NAMES, KNNNovelty, cic_to_features

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.environ.get("SHIELDEDGE_BASELINE") or os.path.join(BASE_DIR, "models", "local", "network_baseline.joblib")
MIN_FLOWS = 200
MAX_LOCAL = 20_000


def _flagged_share(det, feats) -> float:
    res = det.predict_frame(feats, "baseline")
    return float(np.mean([r["verdict"] != "SAFE" for r in res])) if res else 0.0


def learn_baseline(det, flows, holdout: float = 0.3, seed: int = 0, source: str = "") -> dict:
    """Return a new model bundle whose kNN reference set also contains this network's flows.

    `flows` is a CICFlowMeter-style DataFrame (flow_meter.pcap_to_flows). A random `holdout`
    share is kept out of the reference set to measure the flagged share before and after."""
    if det.bundle is None:
        raise ValueError("network model not loaded")
    # Never learn a scan as "normal": drop every flow from a device that scans within the capture.
    from shieldedge.scan_detector import scan_alerts
    scanners = sorted({a["src"] for a in scan_alerts(flows)})
    if scanners and len(flows):
        flows = flows[~flows["Src IP"].astype(str).isin(scanners)]
    feats = cic_to_features(flows).reindex(columns=FLOW_FEATURE_NAMES)
    if len(feats) < MIN_FLOWS:
        raise ValueError(f"only {len(feats)} flows; record at least {MIN_FLOWS} (about 10 minutes of normal use)")
    rng = np.random.RandomState(seed)
    idx = rng.permutation(len(feats))
    n_hold = int(len(feats) * holdout)
    hold, learn = feats.iloc[idx[:n_hold]], feats.iloc[idx[n_hold:]]

    before = _flagged_share(det, hold)
    pipe = det.bundle["pipeline"]
    X_learn, _ = det._matrix(learn)
    Z_local = pipe[:-1].transform(X_learn)
    if len(Z_local) > MAX_LOCAL:
        Z_local = Z_local[rng.choice(len(Z_local), MAX_LOCAL, replace=False)]
    knn_old = pipe.steps[-1][1]
    Z_ref = np.vstack([knn_old.nn_._fit_X, Z_local])

    knn = KNNNovelty(n_neighbors=knn_old.n_neighbors, n_reference=len(Z_ref), random_state=knn_old.random_state)
    knn.fit(Z_ref)
    bundle = copy.copy(det.bundle)
    new_pipe = copy.deepcopy(pipe)
    new_pipe.steps[-1] = (new_pipe.steps[-1][0], knn)
    bundle["pipeline"] = new_pipe
    bundle["meta"] = dict(det.bundle.get("meta", {}), baseline={
        "created": time.strftime("%Y-%m-%d %H:%M"), "source": os.path.basename(source),
        "local_flows": int(len(Z_local)), "holdout_flows": int(n_hold), "excluded_scanners": scanners})

    old_bundle, det.bundle = det.bundle, bundle
    try:
        after = _flagged_share(det, hold)
    finally:
        det.bundle = old_bundle
    bundle["meta"]["baseline"].update(flagged_before=round(before, 3), flagged_after=round(after, 3))
    from shieldedge.beacon import known_series_from
    bundle["known_series"] = known_series_from(flows)  # for beacon alerts: what was already normal here
    return bundle


def save_baseline(bundle: dict, path: str = None) -> str:
    path = path or DEFAULT_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    joblib.dump(bundle, path)
    return path


def load_baseline(det, path: str = None) -> dict:
    """Switch `det` to the saved baseline if one exists; returns its info (or {})."""
    path = path or DEFAULT_PATH
    if not os.path.exists(path):
        return {}
    obj = joblib.load(path)
    if isinstance(obj, dict) and "pipeline" in obj and "baseline" in obj.get("meta", {}):
        det.bundle = obj
        det.medians = obj.get("medians", det.medians)
        return dict(obj["meta"]["baseline"], known_series=obj.get("known_series", []))
    return {}
