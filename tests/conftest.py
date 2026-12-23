import os

# Never let a learned network baseline on this machine change test results.
os.environ.setdefault("SHIELDEDGE_BASELINE", os.path.join(os.path.dirname(__file__), "_no_baseline.joblib"))
