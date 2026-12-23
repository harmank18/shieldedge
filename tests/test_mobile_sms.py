"""The phone-side SMS model (exported files + pure-Python scorer) gives the same scores as scikit-learn."""

import importlib.util
import os

import joblib
import numpy as np
import pandas as pd
import pytest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def mobile(tmp_path_factory):
    spec = importlib.util.spec_from_file_location("export_sms_mobile", os.path.join(BASE, "models", "export_sms_mobile.py"))
    exp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(exp)
    out = str(tmp_path_factory.mktemp("sms_model"))
    exp.export(out)
    from shieldedge.mobile_sms import MobileSMSModel
    return MobileSMSModel(out)


def test_same_probabilities_as_sklearn(mobile):
    from shieldedge.sms_detector import clean_text, preprocess_text, unlookalike
    b = joblib.load(os.path.join(BASE, "models", "sms_pipeline.joblib"))
    texts = []
    for f in ["india_sms_test.csv", "india_sms_hindi_test.csv", "india_sms_2025_types_test.csv"]:
        texts += pd.read_csv(os.path.join(BASE, "data", "curated", f)).message.tolist()
    texts += ["Forwarded many times 🚨 *KYC* blocked", "", "x", "आपका खाता"]
    ref = b["pipeline"].predict_proba([preprocess_text(unlookalike(clean_text(t)), b["mask_links"]) for t in texts])[:, 1]
    mine = np.array([mobile.probability(t) for t in texts])
    assert np.max(np.abs(mine - ref)) < 1e-6


def test_thresholds_exported(mobile):
    b = joblib.load(os.path.join(BASE, "models", "sms_pipeline.joblib"))
    assert mobile.meta["threshold_scam"] == b["threshold_scam"] and len(mobile.meta["folds"]) == 5
